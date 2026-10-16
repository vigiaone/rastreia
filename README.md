# cve-watch

A small, dependency-free watcher that tells you when a **critical vulnerability** shows up in the software
you actually run, and stays quiet the rest of the time.

```
Rancher: CVE-2026-88804 (CVSS 9.4)
Unauthenticated update of public UI settings leading to stored cross-site scripting in Rancher
published 2026-09-23, 22 days ago
fix: upstream 2.15.2, 2.14.6, 2.13.10, 2.12.14, 2.11.18
https://github.com/rancher/rancher/security/advisories/GHSA-992f-xh8r-jg2f
```

It reads trusted public sources every few hours, keeps only what is critical for the products you list, and
sends each finding **once** to Mastodon, Mattermost and/or e-mail.

- **Critical only:** CVSS ≥ 9.0, rated CRITICAL by the vendor, or listed in the
  [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog.
- **Is there a fix?** Each alert shows the fixed upstream versions and, optionally, the Debian package status per release.
- **When:** publication date and, for KEV entries, the date exploitation was confirmed (with "N days ago").
- **No noise:** each vulnerability is sent once and sent again only if it gets worse (enters KEV or becomes critical).
- **Configuration only:** products and channels live in one TOML file. Adding a product means adding a few lines, not code.
- **No dependencies:** Python 3.11+ standard library only. Runs from cron or a systemd timer.

## Sources

| Source | Used for |
|---|---|
| [NVD API 2.0](https://nvd.nist.gov/developers/vulnerabilities) | CVEs by CPE (product identifier) or keyword, CVSS score, fixed version range |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | vulnerabilities exploited in the wild |
| [GitHub security advisories](https://docs.github.com/en/code-security/security-advisories) | per repository; many vendors publish here first, with patched versions |
| [Debian security tracker](https://security-tracker.debian.org/tracker/) | optional: fixed package version per Debian release |

Two filters keep NVD results relevant. A CVE only counts for a CPE when that product is itself marked
*vulnerable*, not just the platform something else runs on. CVEs published more than `max_age_days` ago
(default 90) are skipped, because NVD re-analyses old entries all the time.

## Notifiers

| Notifier | Delivery |
|---|---|
| `mastodon` | one status per finding, a direct message to `mention` by default |
| `mattermost` | one incoming-webhook message per run (Slack-compatible payload) |
| `email` | one SMTP message per run (STARTTLS on 587 or TLS on 465) |

Notifiers are independent: one failing does not block the others. If **all** of them fail, findings are not
marked as sent and the next run retries.

## Install

```sh
git clone https://gitlab.gutocarvalho.net/open/cve-watch.git
cd cve-watch
cp config.example.toml config.toml        # pick products and notifiers
```

Run it in place with `python3 -m cve_watch`, or install the `cve-watch` command with
`pipx install git+https://gitlab.gutocarvalho.net/open/cve-watch.git`.

## Secrets

Secrets never go in `config.toml`. Each `*_env` key names the environment variable that holds the value:

| Variable | Needed for | How to get it |
|---|---|---|
| `NVD_API_KEY` | optional, strongly recommended | [request one](https://nvd.nist.gov/developers/request-an-api-key) (free). A run drops from ~6 min to ~1 min |
| `GITHUB_TOKEN` | optional | fine-grained token, public repositories read-only, no extra permissions |
| `CVEWATCH_MASTODON_TOKEN` | `mastodon` | Preferences → Development → New application, scope `write:statuses` only. A dedicated bot account is a good idea |
| `CVEWATCH_MATTERMOST_WEBHOOK` | `mattermost` | Integrations → Incoming webhooks |
| `CVEWATCH_SMTP_PASSWORD` | `email` | password of the sending account |
| `CVEWATCH_KUMA_PUSH_URL` | **required** heartbeat | push monitor URL in [Uptime Kuma](https://github.com/louislam/uptime-kuma) (or any URL accepting `?status=up\|down&msg=`) |

## Heartbeat (required)

A security watcher that dies quietly is worse than none: you would read the silence as "nothing critical".
Every real run therefore pings a heartbeat URL, `up` on success and `down` with the reason when a source
or a notifier fails, and refuses to start without one. Create a **push monitor** in Uptime Kuma with an
interval a bit longer than your schedule (e.g. 7 h for a 6 h cron), and export its URL. `--dry-run` and
`--test-notifiers` don't need it.

## Usage

```sh
python3 -m cve_watch -c config.toml --dry-run --since 30d   # print what would be sent; touches nothing
python3 -m cve_watch -c config.toml --test-notifiers        # send a fake alert through every enabled notifier
python3 -m cve_watch -c config.toml --init                  # first run: mark current findings as seen, send nothing
python3 -m cve_watch -c config.toml                         # normal run
```

Without `--since`, a run looks back from the previous run, with two days of overlap because NVD scores arrive
late. The first run looks back `first_run_days`. The exit code is `0` on success and `1` when a source or a
notifier failed. The heartbeat then reports `down` with the reason.

### Scheduling

Cron, every 6 hours:

```cron
17 */6 * * * cd /opt/cve-watch && . ./env && python3 -m cve_watch -c config.toml >> cve-watch.log 2>&1
```

For systemd, see [`contrib/`](contrib/) for a hardened service and timer.

## Configuring products

Each `[[products]]` entry is plain data:

```toml
[[products]]
name = "Rancher"                                  # label used in alerts
cpes = ["cpe:2.3:a:suse:rancher"]                 # NVD product identifiers (prefix match)
keywords = []                                     # NVD free-text search, for products without a CPE
github_repos = ["rancher/rancher"]                # repositories whose security advisories are read
kev = ["Rancher"]                                 # regexes on "vendor product" in CISA KEV
include = []                                      # regexes; if set, the description must match one
exclude = []                                      # regexes; matching descriptions are dropped
debian_packages = []                              # Debian source packages for the "fix: debian ..." part
```

A **CVE** identifies a vulnerability (`CVE-2026-88804`). A **CPE** identifies a product
(`cpe:2.3:a:suse:rancher`; `a` = application, `o` = operating system, `h` = hardware). To find the CPE of a
product, search the [NVD CPE dictionary](https://nvd.nist.gov/products/cpe/search) or ask the API:

```sh
curl -s 'https://services.nvd.nist.gov/rest/json/cpes/2.0?keywordSearch=proxmox&resultsPerPage=50' \
  | python3 -c 'import json,sys; print(*sorted({":".join(p["cpe"]["cpeName"].split(":")[:5]) for p in json.load(sys.stdin)["products"]}), sep="\n")'
```

The example config watches the Linux kernel, Proxmox VE / Backup Server / Mail Gateway, QEMU/KVM, Rancher,
RKE2, Harvester, Mastodon, Docker, nginx, ingress-nginx, Kubernetes, containerd and etcd.

## Adding a notifier

Create `cve_watch/notifiers/<name>.py` with a `Notifier` subclass that sets `name` and implements
`send(findings)`, then register it in `cve_watch/notifiers/__init__.py`. Its `[notifiers.<name>]` table is
passed in as `self.cfg`. Use `secret(self.cfg, "token")` to read `token_env`, and `format_item(f)` for the
standard text.

## State

`state.json` (path set by `state_file`) records what was sent and when the last run happened. Delete it, or
run with `--init`, to start over.

## Limitations

- It tells you that a critical vulnerability exists and where it is fixed, not whether **your** version is
  affected. Comparing against the versions you run is on the roadmap.
- Vendor kernels such as Proxmox's (based on Ubuntu's) are not in the Debian tracker, so the Debian line only
  applies to stock Debian systems.
- Coverage is as good as the sources: very new CVEs may not have a CPE or a score yet. GitHub advisories and
  KEV usually fill that gap.

## License

[MIT](LICENSE)
