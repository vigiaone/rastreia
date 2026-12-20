# rastreia

> Formerly **cve-watch** (renamed in 0.17.0). The settings keep the `CVE_WATCH_` prefix, the
> default database file is still `cve-watch.db` and API tokens still read `cve-watch_<id>_<secret>`.

A small watcher that tells you when a **critical vulnerability** shows up in the software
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
- **One static binary:** written in Go, shipped as a distroless image. Runs from cron or a systemd timer.
- **A panel:** `rastreia serve` shows everything found, by period (today to one year), product, KEV and fix status.

> Until 0.2 rastreia (then called cve-watch) was Python (`cve_watch/`, still in the repository). 0.3 is the Go rewrite with the same
> command line and `config.toml`; the first run imports the old `state.json`, so nothing is sent twice.

## Contents

- [Screenshots](#screenshots)
- [Sources](#sources)
- [Notifiers](#notifiers)
- [Install](#install)
- [Secrets](#secrets)
- [Heartbeat (optional, recommended)](#heartbeat-optional-recommended)
- [Daily summary (optional)](#daily-summary-optional)
- [Usage](#usage)
- [API (read only)](#api-read-only)
- [Configuring products](#configuring-products)
- [Adding a notifier](#adding-a-notifier)
- [State](#state)
- [Limitations](#limitations)
- [Testing and security](#testing-and-security)
- [License](#license)

## Screenshots

| | |
|---|---|
| [![Panel](docs/screenshots/main.png)](docs/screenshots/main.png)<br>**Panel**: critical CVEs by period and product, sources' health | [![Products](docs/screenshots/products.png)](docs/screenshots/products.png)<br>**Products**: from config.toml and from the web, as examples or templates |
| [![Settings](docs/screenshots/settings.png)](docs/screenshots/settings.png)<br>**Settings → Schedule**: frequency, daily summary, holding alerts, check now | [![Accounts](docs/screenshots/manage-users.png)](docs/screenshots/manage-users.png)<br>**Accounts** (local sign-in, from open/gcn/goweb) |
| [![Your account](docs/screenshots/account.png)](docs/screenshots/account.png)<br>**Your account**: password, TOTP, sign out everywhere | |

## Sources

| Source | Used for |
|---|---|
| [NVD API 2.0](https://nvd.nist.gov/developers/vulnerabilities) | CVEs by CPE (product identifier) or keyword, CVSS score, fixed version range |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | vulnerabilities exploited in the wild |
| [GitHub security advisories](https://docs.github.com/en/code-security/security-advisories) | per repository; many vendors publish here first, with patched versions |
| [Debian security tracker](https://security-tracker.debian.org/tracker/) | optional: fixed package version per Debian release |

Two filters keep NVD results relevant. A CVE only counts for a CPE when that product is itself marked
*vulnerable*, not just the platform something else runs on. CVEs published more than `max_age_days` ago
(default 90) are skipped, because NVD re-analyses old entries all the time. That cap is NVD-only: an older
CVE still alerts when it enters CISA KEV or when its GitHub advisory is updated.

**CVEs NVD has not analysed yet.** A new CVE can sit for days as *Received* or *Awaiting Analysis*: no
CPE, and NVD's severity filter skips it, so the alert searches cannot see it even when its publisher rates
it 9+. Each run also reads every CVE NVD changed since the last read and keeps those whose description
names a watched product (its name, each part of a name like "QEMU / KVM", its keywords; whole words, never
inside a file name, and as written when 3 characters or fewer, so "go" is not Go) or comes from one of its
`cna` (NVD's sourceIdentifier: Go's CVEs never say "Go", so the Go product lists `security@golang.org`);
its include/exclude rules apply. They are listed at the end of the panel, never alerted, and leave it when NVD
analyses them below 9, when an alert covers them, or after 120 days.

Each alert starts with why it fires now, so an old CVE does not read like a stale alert:

- `critical vulnerability`: first time seen;
- `old vulnerability, just added to CISA KEV`: published more than 30 days ago, entered KEV in the last week;
- `old vulnerability, recently updated to critical`: published more than 30 days ago, changed upstream since;
- `update` (now exploited in the wild / now rated critical): already sent, and it got worse.

The date line shows when it was published, last updated upstream and added to KEV. Every alert ends
with a link (NVD or the advisory); the summary is shortened so the link always fits in `max_chars`.

## Notifiers

| Notifier | Delivery |
|---|---|
| `mastodon` | one status per finding, a direct message to `mention` by default; `markdown = true` for servers that render it |
| `mattermost` | one incoming-webhook message per run (Slack-compatible payload) |
| `email` | one SMTP message per run (STARTTLS on 587 or TLS on 465) |

Notifiers are independent: one failing does not block the others. If **all** of them fail, findings are not
marked as sent and the next run retries.

## Install

### Docker image

Public: pulling needs no account. The image is
[`registry.gutocarvalho.net/images/rastreia`](https://gitlab.gutocarvalho.net/images/rastreia/container_registry).
Each build is tagged `X.Y.Z-BUILD` (immutable: pin this one), `X.Y.Z` and `latest`; the
versions are in the [CHANGELOG](CHANGELOG.md).

```sh
docker pull registry.gutocarvalho.net/images/rastreia:latest
```

With Docker (the image is `registry.gutocarvalho.net/images/rastreia`; pin an `X.Y.Z-BUILD` tag):

```sh
mkdir -p /srv/rastreia && chown 65532 /srv/rastreia
curl -o /srv/rastreia/rastreia.yaml https://gitlab.gutocarvalho.net/open/gcn/rastreia/-/raw/main/config.example.yaml
# edit it: products, notifiers, and database: /data/cve-watch.db
docker run --rm --env-file /etc/rastreia/secrets.env -v /srv/rastreia:/data \
  registry.gutocarvalho.net/images/rastreia:<X.Y.Z-BUILD> -c /data/rastreia.yaml --dry-run --since 30d
```

From source (Go 1.26+): `go build -o rastreia .`

## The configuration file

`rastreia.yaml` (decision 0010) holds the products, sources, notifiers and the rest; secrets never
go in it. The format follows the file name: `.yaml`/`.yml` is YAML, anything else is the older
TOML (`config.toml`, still read). Unknown keys, bad regexes and a `*_env` value that is not a
variable name are refused when the file loads, naming what is wrong.

```sh
rastreia config import config.toml > rastreia.yaml   # convert (values only: TOML comments stay behind)
rastreia config check rastreia.yaml                  # what the worker would say about the file
```

The worker reads the file again when it changes, between jobs: a pipeline can write it and the
next tick (30 s) takes it, with no restart. A file that does not load is refused and logged once,
and the config in force stays; across a restart too, when `CVE_WATCH_DB` is set: the worker
keeps the last accepted file in the database and starts on it. Only `database` and the default
schedule's time zone are read at start. Write the file atomically (to a temporary name, then
`mv`), and in a container mount its directory, not the file itself (a mounted file keeps the old
content after an `mv`). The panel does not read the file: products from it show there after the
next check.

## Secrets

Secrets never go in the configuration file. Instead, every setting that needs one ends in `_env` (`token_env`,
`webhook_url_env`, `password_env`, `api_key_env`, `url_env`), and its value is the **name of an environment
variable**, not the secret itself:

```yaml
notifiers:
  mastodon:
    token_env: CVEWATCH_MASTODON_TOKEN   # "read the token from $CVEWATCH_MASTODON_TOKEN"
```

So the file holds no secrets and can be versioned or shared safely. You only need the variables for the
features you enable:

| Variable | Needed for | How to get it |
|---|---|---|
| `NVD_API_KEY` | optional, strongly recommended | [request one](https://nvd.nist.gov/developers/request-an-api-key) (free). A run drops from ~6 min to ~1 min |
| `GITHUB_TOKEN` | optional | fine-grained token, public repositories read-only, no extra permissions |
| `CVEWATCH_MASTODON_TOKEN` | `mastodon` | Preferences → Development → New application, scope `write:statuses` only. A dedicated bot account is a good idea |
| `CVEWATCH_MATTERMOST_WEBHOOK` | `mattermost` | Integrations → Incoming webhooks |
| `CVEWATCH_SMTP_PASSWORD` | `email` | password of the sending account |
| `CVEWATCH_KUMA_PUSH_URL` | optional, recommended heartbeat | push monitor URL in [Uptime Kuma](https://github.com/louislam/uptime-kuma) (or any URL accepting `?status=up\|down&msg=`) |

How you set the variables is up to you. The simplest is a single `env` file next to the config, readable only
by the user that runs rastreia (`chmod 600 env`). Use plain `KEY=value` lines, which both the shell and
systemd's `EnvironmentFile=` understand:

```sh
NVD_API_KEY=...
GITHUB_TOKEN=...
CVEWATCH_MASTODON_TOKEN=...
CVEWATCH_MATTERMOST_WEBHOOK=https://chat.example/hooks/...
CVEWATCH_KUMA_PUSH_URL=https://kuma.example/api/push/...
```

That is all: one `rastreia.yaml` and, optionally, one `env` file.

## Heartbeat (optional, recommended)

A security watcher that dies quietly can be read as "nothing critical". With a heartbeat configured, every
real run pings a URL: `up` on success, or `down` with the reason when a source or a notifier fails. A source
that is only down for now (a timeout, a network error, HTTP 429 or 5xx after every retry) is not a failure:
the run reports `up`, names the source in the message, and searches the same window again next time; the
worker also sends a "source unavailable" notice. Create a
**push monitor** in Uptime Kuma with an interval a bit longer than your schedule (e.g. 7 h for a 6 h cron),
and export its URL. Without a `[heartbeat]` section, rastreia runs without one.

## Central platform (optional)

rastreia works on its own. To also see its findings on a central platform such as
[vigia.one](https://app.vigia.one), with other tools' data, per organization, add:

```yaml
vigia_central:
  url: https://app.vigia.one
  token_env: VIGIA_CENTRAL_TOKEN   # the installation's token, made on the platform
```

Each critical finding is queued in the database when it is stored, and the worker sends the
queue, retrying while the platform is away. Alerts don't change: they go out once, whatever the
platform does. `rastreia report-all -c rastreia.yaml` queues every finding already stored (the
first time). A change takes effect when the worker restarts. Only the Go version sends.

## Daily summary (optional)

Silence is ambiguous: no alert can mean "nothing critical" or "the watcher is broken". Run
`--daily-summary` once a day and it looks at the previous day, in the `[daily_summary]` time zone:

| Previous day | Message |
|---|---|
| a critical alert was sent | none (the alert already said it) |
| no alert, every check succeeded | "No critical security problems were found on {date} ({runs} checks)." |
| no alert, some check failed | "could not confirm {date}: {failed} of {runs} checks failed" |
| no check ran | "did not run on {date}" |

Then, even on a day with alerts, how many CVEs NVD has not analysed yet were first listed that day, per
product ("- nginx: 16", counts only), and one link to them on the panel; set `panel_url` for the link.

It reads the run log that normal runs keep in the state file (last 14 days), so it fetches nothing and is
cheap. The texts are configurable, so the summary can be in any language.

## Usage

```sh
rastreia -c rastreia.yaml --dry-run --since 30d   # print what would be sent; writes nothing
rastreia -c rastreia.yaml --test-notifiers        # send a fake alert through every enabled notifier
rastreia -c rastreia.yaml --init                  # first run: record current findings, send nothing
rastreia -c rastreia.yaml                         # normal run
rastreia -c rastreia.yaml --daily-summary         # once a day: report on yesterday (add --dry-run to print)
rastreia serve                                  # the panel (settings from CVE_WATCH_* variables)
```

Without `--since`, a run looks back from the previous run, with two days of overlap because NVD scores arrive
late. The first run looks back `first_run_days`. The exit code is `0` on success and `1` when a source or a
notifier failed (a source that is only unavailable for now does not count: see Heartbeat). If configured, the heartbeat then reports `down` with the reason.

### Scheduling

`rastreia worker -c rastreia.yaml` runs all the time (its own container, no published port): it
keeps the schedule in the database, queues the due checks and the daily summary, and runs them. The
schedule is changed on the panel (Settings → Schedule): every 1, 3, 6, 12 or 24 hours at a given
minute, the summary hour and time zone, holding alerts for maintenance, and "check now". The first
start writes the default (every 6 h at minute 17, summary at 10:00). See
[`docker-compose.yml`](docker-compose.yml) and decision [0004](docs/decisions/0004-worker-and-queue.md).

The one-shot `rastreia -c rastreia.yaml [--dry-run]` still works; with the worker up, use it only
with `--dry-run` (two fetchers could send the same alert twice).

### Notification channels

Settings → Notifications lists the channels alerts go to: Mastodon (a DM or post from a bot
account), Mattermost (or a Slack-compatible incoming webhook) and e-mail. Each one picks what it
receives (critical alerts, the daily summary, a notice when a check fails), can send a test, and
logs every delivery. Secrets are sealed for the worker and never shown back. While no channel exists
there, the notifiers in `config.toml` are used; "Import from the config file" turns them into channels.
Kinds are declared as data, so adding Slack, Telegram, ntfy or a signed webhook needs no new page
(decision [0006](docs/decisions/0006-notification-channels.md)).

### Credentials

The NVD API key and a GitHub token (both optional; they lift the sources' rate limits) can be saved
on the panel, Settings → Credentials. What is typed is sealed with the worker's public key: only the
worker, which holds `CVE_WATCH_WORKER_KEY` (64 hex characters, e.g. `openssl rand -hex 32`), can
read it; the panel and its pages cannot. Saved credentials win over the worker's `*_env` variables.
Use a GitHub token with no scopes: one with any scope fails the test. Decision
[0005](docs/decisions/0005-sealed-secrets.md).

### Panel

`rastreia serve` reads the same SQLite file and serves a read-only panel in Portuguese and English: findings
by period (today, 7 and 30 days, 6 months, 1 year), per product, with KEV, fix and Debian status, the health
of each source and, at the end, the CVEs NVD has not analysed yet, grouped by product (10 each; the product
filter shows all of them, 25 a page). Settings are in [`.env.example`](.env.example) and a compose file in
[`docker-compose.yml`](docker-compose.yml).

**Products on the web.** Editors and administrators add products on `/products` instead of editing
`config.toml`: a form with CPEs (and a search in the NVD CPE dictionary), keywords, GitHub repos,
Debian packages and the KEV/include/exclude regexes, a **Test** button that runs the sources for the
last 119 days without storing anything, and the equivalent `[[products]]` block. The checker merges
them into every run; a new product's first run records what exists without alerting. Products in
`config.toml` stay there and are read-only on the web; a name in the file always wins.

Every page needs a signed-in viewer. Sign-in comes from [open/gcn/goweb](https://gitlab.gutocarvalho.net/open/gcn/goweb):
`CVE_WATCH_AUTH=mastodon` (roles of a Mastodon instance), `oidc` (any OpenID Connect provider) or `local`
(accounts kept by rastreia, with TOTP for administrators by default; `CVE_WATCH_TOTP_LEVEL=off`
makes it optional for everyone, `viewer` or `editor` asks it from that level up). Local accounts are managed with
`rastreia user add|passwd|level|disable|enable|totp-reset|delete|list`, and by administrators on
`/admin/users`. The health check, the stylesheet and the release notes stay public.

## API

The panel's data as JSON, for scripts and agents, and a few writes (decision 0011): products
made outside the config file, and "check now". Reading needs a token or a signed-in browser
session (so the URLs also open in a browser); **writing needs a token with the route's scope**,
never a session. Tokens come from [open/gcn/goweb](https://gitlab.gutocarvalho.net/open/gcn/goweb)
(its decisions 0008 and 0009) and never open a page or a form.

The API follows the family's common style (goweb's `api` package, decision 0009 there), shared
with atualiza and updates. **The contract is [`openapi.yaml`](openapi.yaml)** (OpenAPI 3.1),
also served, public, at `GET /api/v1/openapi.json`; a test fails if a route is missing from it
or it lists one that does not exist.

### Make a token

Signed in, open **API** in the menu (`/api-docs`): name the token, pick 1, 7 or 30 days and copy
it (it shows once); your tokens are listed there and you revoke them there. Those read only
(goweb decision 0014). The page also documents every route, signed in or not.

For a write scope, or a longer lifetime, on the host, in the panel's container (the tokens live in `CVE_WATCH_DATA`, next to the accounts):

```sh
# prints the token once: send it straight to the vault, never to the terminal or a file
docker exec rastreia-web /rastreia token add claude --days 365 --by guto \
  | psono create CVEWATCH_API_TOKEN          # any vault CLI that reads stdin

# a token that also writes products (Terraform, the CLI, the MCP server): name every scope,
# read included (a token with scopes reads only if it holds "read")
docker exec rastreia-web /rastreia token add terraform --days 90 --by guto \
  --scope read --scope products:write --scope checks:write | psono create RASTREIA_TF_TOKEN

docker exec rastreia-web /rastreia token list            # id, name, scopes, created, expires, last used
docker exec rastreia-web /rastreia token revoke <id>     # stops working at once
```

The token reads `cve-watch_<id>_<secret>`. The file keeps only a hash of the secret, so a lost
token is revoked and made again, never recovered. Without `--days` it never expires.

### Call it

```sh
TOKEN="$(psono get CVEWATCH_API_TOKEN)"
curl -s -H "Authorization: Bearer $TOKEN" "https://cve.example.org/api/v1/pending?product=nginx"
```

| Route | Returns |
|---|---|
| `GET /api/v1/findings?days=30&product=&q=&kev=1&open=1` | critical findings: id, product, summary, score, KEV, fixed versions, Debian status, sources, links, dates, why it was sent |
| `GET /api/v1/pending?product=&q=` | CVEs NVD has not analysed yet, highest publisher score first, with the count per product and when NVD was last read |
| `GET /api/v1/products?days=30` | every watched product: origin (file or web), paused, how it is searched, findings in the window |
| `GET /api/v1/health` | the common health answer (`app`, `version`, `status` ok/degraded/down, `checks`: `last_check`, `source:<name>`), plus the last check, each source over the last 24 h and the last NVD read |
| `GET /api/v1/cve/{id}` | one CVE (or GHSA): its finding and/or its pending entry; 404 when rastreia has neither |
| `GET /api/v1/products/{name}` | one product, every field (name URL-encoded: `QEMU%20%2F%20KVM`; case does not matter) |
| `GET /api/v1/config` | the config file as the worker last saw it: format, products, when it was read, the last refusal |
| `GET /api/v1/openapi.json` | the contract, public (no token) |

Writes (`products:write`; `checks:write` for the last one):

| Route | Does |
|---|---|
| `POST /api/v1/products` | add a product (201); stored as "web", by `token:<name>`; its first check records, does not alert |
| `PUT /api/v1/products/{name}` | replace a web product's settings, `paused` included (200); the name does not change |
| `DELETE /api/v1/products/{name}` | remove a web product (204); no pause first, unlike the panel |
| `POST /api/v1/checks` | queue a check now (202); the worker runs it; one at a time (409 `already_queued`) |

Bodies are one JSON object with known fields only (`name`, `note`, `paused`, `cpes`, `keywords`,
`github_repos`, `kev`, `include`, `exclude`, `debian_packages`, `cna`), checked by the panel's
rules: a failure is `422 invalid` with one entry per field in `fields`. Products from the config
file are read-only: a write answers `409 managed_by_file` (change the file); a web product with
the same name, `409 name_taken`.


- Lists take `limit` (1 to 200, default 50) and `offset`, and say the `total`.
- `days` is 1 to 365 (default 30). Every answer carries the app's `version`.
- Times are RFC 3339 in UTC (`null` when unknown). Text from the sources is JSON-escaped data.
- Errors are JSON: `{"error": "<code>", "message": "<short English text>"}`. Codes:
  - `400 bad_parameter` or `bad_id`
  - `401 unauthorized`: no token, or a bad or expired one
  - `403 forbidden`: the token lacks the route's scope (or a session tried to write)
  - `404 not_found`
  - `429 too_many_attempts`: repeated bad tokens from one address
  - `503 unavailable`: the tokens file can't be read

  Answers are never cached (`no-store`).
- Behind a proxy, set `CVE_WATCH_TRUSTED_PROXIES` (as for the sign-in) so the bad-token limit
  counts each client, not the proxy.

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
cna = []                                          # who publishes its CVEs (NVD sourceIdentifier), for the "not analysed yet" list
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

One database keeps every critical finding with its details, what was sent and when, the run log, the
schedule and queue, credentials and channels. In production it is PostgreSQL: `CVE_WATCH_DB` holds the DSN
(it wins over `database` in config.toml, so the password never goes in the file) and `CVE_WATCH_DATA` the
directory of accounts and API tokens. Without it, a SQLite file (`database`, default `cve-watch.db`; WAL
mode lets the checker and the panel use it at once). If `state_file` points to the Python version's
`state.json`, the first run imports it once. Run with `--init` on a new database to record what exists
today without alerting.

To move from SQLite to PostgreSQL (decision 0009): stop the worker and the panel, back up the file, then
`CVE_WATCH_DB=postgres://... rastreia db import /data/cve-watch.db` into a fresh database. It copies every
table in one transaction, prints the rows read and written per table, and refuses a database that already
has data. The SQLite file is only read: going back is starting the old image with the old settings.

## Limitations

- It tells you that a critical vulnerability exists and where it is fixed, not whether **your** version is
  affected. Comparing against the versions you run is on the roadmap.
- Vendor kernels such as Proxmox's (based on Ubuntu's) are not in the Debian tracker, so the Debian line only
  applies to stock Debian systems.
- Coverage is as good as the sources: very new CVEs may not have a CPE or a score yet. GitHub advisories and
  KEV usually fill that gap, and the panel lists the ones NVD has not analysed (matched by name, so it has
  some noise: "Docker" also catches tools that ship a Docker image).
- Alerts use NVD's CVSS v3 severity filter: a CVE rated critical only in CVSS v4 does not alert.

## Testing and security

GitLab CI ([`.gitlab-ci.yml`](.gitlab-ci.yml)) runs on every push and merge request:

- Blocking: `test` (`go vet`, `gofmt`, the Go tests and `govulncheck`); `test:py3.11` and `test:py3.13`
  (the Python version, while it is still in the repository); `gitleaks` (secrets committed to the repository) and `trivy`
  (critical vulnerabilities with a fix, secrets, misconfigurations), from the shared security stage
  in `open/gcn/ci-templates` (file `security.yml`, on `main` and merge requests).
- Informative (reported, not blocking): `semgrep`, `yamllint` and `poutine` (security of the CI
  pipeline itself).

The tests use no network (fake upstreams). Two third-party Go modules: `github.com/BurntSushi/toml` and
`modernc.org/sqlite`, checked by `govulncheck`. On `main`, CI builds and publishes the image.

Please report vulnerabilities to contato@gutocarvalho.net.

## License

[MIT](LICENSE)
