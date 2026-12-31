# rastreia

Tells you when a **critical vulnerability** shows up in the software you actually run, and stays
quiet the rest of the time. It reads trusted public sources every few hours, keeps only what is
critical for the products you list, sends each finding **once** to Mastodon, Mattermost, Slack,
ntfy and/or e-mail, and shows everything on a panel. The gutocarvalho.net install is
[rastreia.gutocarvalho.net](https://rastreia.gutocarvalho.net) (sign-in only). rastreia is part
of the **vigia** stack, next to [atualiza](https://gitlab.gutocarvalho.net/open/vigia/atualiza),
[monitora](https://gitlab.gutocarvalho.net/open/vigia/monitora) and
[registra](https://gitlab.gutocarvalho.net/open/vigia/registra), and can report to
[vigia](https://gitlab.gutocarvalho.net/open/vigia/centraliza), the stack's central dashboard.

> Formerly **cve-watch** (renamed in 0.17.0). Since 1.0 the settings are only in `rastreia.yaml`
> and the variables are `RASTREIA_*`: an old `CVE_WATCH_*` name stops the process at start, naming
> its new name (CHANGELOG 1.0.0, "Upgrading"). The default database file is still `cve-watch.db`
> and API tokens still read `cve-watch_<id>_<secret>`.

## Made for agents

> **The goal of rastreia is to be used by an agent, through the API.** The web panel is
> information for people. The API is for automation and, above all, for the agent that does the
> work with you.

1. **The agent reads** the open findings (`GET /api/v1/findings`).
2. **It plans:** checks whether they affect your machines and writes the plan to fix them.
3. **You approve** the plan, or change it.
4. **It carries out** the approved plan on your machines, with its own access, and checks the
   result.

A first request: *"Do the open findings affect our machines? Write the plan for those that do."*

The setup is ready to use in [open/vigia/agente](https://gitlab.gutocarvalho.net/open/vigia/agente): SSH keys, vault, work rules, a skill
and the [guide](https://gitlab.gutocarvalho.net/open/vigia/agente/-/blob/main/docs/guide.md) ([português](https://gitlab.gutocarvalho.net/open/vigia/agente/-/blob/main/docs/guide.pt.md)).

## Contents

- [Made for agents](#made-for-agents)
- [How it works](#how-it-works)
- [Sources](#sources)
- [Notifiers](#notifiers)
- [Install](#install)
- [API](#api)
- [The configuration file](#the-configuration-file)
- [Heartbeat (optional, recommended)](#heartbeat-optional-recommended)
- [Central platform (optional)](#central-platform-optional)
- [Daily summary (optional)](#daily-summary-optional)
- [Usage](#usage)
- [Configuring products](#configuring-products)
- [Adding a notifier](#adding-a-notifier)
- [State](#state)
- [Limitations](#limitations)
- [Architecture](#architecture)
- [Testing and security](#testing-and-security)
- [Development](#development)
- [Versions](#versions)
- [Metrics and logs](#metrics-and-logs)
- [License](#license)

## How it works

```
Rancher: CVE-2026-88804 (CVSS 9.4)
Unauthenticated update of public UI settings leading to stored cross-site scripting in Rancher
published 2026-09-23, 22 days ago
fix: upstream 2.15.2, 2.14.6, 2.13.10, 2.12.14, 2.11.18
https://github.com/rancher/rancher/security/advisories/GHSA-992f-xh8r-jg2f
```

- **Critical by default:** CVSS ≥ 9.0, rated CRITICAL by the vendor, or listed in the
  [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog.
  A product can ask for more: from a lower score, and before NVD analyses the CVE.
- **Is there a fix?** Each alert shows the fixed upstream versions and, optionally, the Debian package status per release.
- **When:** publication date and, for KEV entries, the date exploitation was confirmed (with "N days ago").
- **No noise:** each vulnerability is sent once and sent again only if it gets worse (enters KEV or becomes critical).
- **Configuration only:** products and channels live in one YAML file (or on the panel). Adding a product means adding a few lines, not code.
- **Two containers:** a worker that keeps the schedule and runs the checks, and a panel
  (`rastreia serve`) that shows everything found, by period (today to one year), product, KEV and fix status.
  Both are one static Go binary in a distroless image, sharing a PostgreSQL database.

| | |
|---|---|
| [![Panel](docs/screenshots/main.png)](docs/screenshots/main.png)<br>**Panel**: critical CVEs by period and product, sources' health | [![Products](docs/screenshots/products.png)](docs/screenshots/products.png)<br>**Products**: from the config file and from the web, as examples or templates |
| [![Settings](docs/screenshots/settings.png)](docs/screenshots/settings.png)<br>**Settings → Schedule**: frequency, daily summary, holding alerts, check now | [![Accounts](docs/screenshots/manage-users.png)](docs/screenshots/manage-users.png)<br>**Accounts** (local sign-in, from open/base/goweb) |
| [![Your account](docs/screenshots/account.png)](docs/screenshots/account.png)<br>**Your account**: password, TOTP, sign out everywhere | |

> Until 0.2 rastreia (then called cve-watch) was Python (removed from the repository in 0.24.2). 0.3 is the Go rewrite with the same
> command line (its `config.toml` became `rastreia.yaml`, the only format since 1.0); the first run imports the old `state.json`, so nothing is sent twice.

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

These are the config file's notifiers. The panel's Settings → Notifications adds channels of the
same kinds plus Slack, ntfy and others (see [Notification channels](#notification-channels)).
Notifiers are independent: one failing does not block the others. If **all** of them fail, findings are not
marked as sent and the next run retries.

## Install

> **Want the whole stack?** [instala](https://gitlab.gutocarvalho.net/open/vigia/instala) puts the central panel, the sign-in and the modules you
> choose on one machine with a few commands; this section installs rastreia on its own.

rastreia is made and tested for containers: Docker Compose, described here, or
[Kubernetes](#other-ways-to-run). Running it outside one is not recommended. It runs on any host with Docker. [`docker-compose.yml`](docker-compose.yml) brings everything
it needs: PostgreSQL, the panel and the worker. Set aside half an hour; most of it is getting the
tokens in step 3.

### 1. What you need

- **One address behind HTTPS** for the panel (e.g. `rastreia.example.org`), from your reverse
  proxy. The sign-in cookie needs HTTPS. The worker has no port.
- **A way to sign in** (step 2), one of:
  - a Mastodon instance where you can make an app (any account can; an admin assigns the roles),
  - an OpenID Connect provider (Keycloak, Zitadel, Authentik...),
  - or rastreia's own local accounts, with nothing outside.
- **Somewhere to send alerts** (step 3), any of: a Mastodon bot account, a Mattermost or Slack
  incoming webhook, an SMTP account, an ntfy topic.
- Optional, free: an [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) (a check
  drops from ~6 min to ~1 min) and a GitHub token. Nothing in rastreia is paid.

```sh
git clone https://gitlab.gutocarvalho.net/open/vigia/rastreia.git && cd rastreia
cp .env.example .env                    # passwords, image, host port: read by docker compose
cp panel.env.example panel.env          # the panel's two secrets (its settings are in rastreia.yaml)
cp worker.env.example worker.env        # the worker: its key and the secrets (step 3)
mkdir -p config && cp config.example.yaml config/rastreia.yaml   # products, sources, notifiers, panel
```

Fill `.env`: each password with `openssl rand -hex 24`. In `panel.env`, set `RASTREIA_SECRET`
and `RASTREIA_AUTH_KEY` to two different values from `openssl rand -hex 32`. In
`config/rastreia.yaml`, set `panel.base_url` to the panel's address and
`panel.trusted_proxies` to your reverse proxy, and list your products (see
[Configuring products](#configuring-products)); the example watches a typical Linux and
Kubernetes stack. Its Mastodon notifier is on and points at `mastodon.example`: fill it in
(step 3) or set its `enabled: false`.

### 2. Sign-in: local accounts, Mastodon or OIDC

Every page needs a signed-in person. Each one gets one of three levels:

| Level | Can |
|---|---|
| viewer | see the panel, the products, the settings and the API page; make their own read tokens |
| editor | also add, change and pause products on the web, and "check now" |
| admin | also change the schedule, the notification channels, the saved credentials and (local) the accounts |

Pick one provider with `panel.sign_in.type` in `config/rastreia.yaml` (see [Settings](#settings)).

**a. Local accounts** (`type: local`, the example's default). rastreia keeps the accounts
in `/data/users.json`. Administrators must set up TOTP at their first sign-in
(`panel.sign_in.local.totp_level` changes who needs it). You make the first administrator after step 4.

**b. Mastodon** (`type: mastodon`). People sign in with their account on an instance, and
their role on it gives the level.
1. Roles: in *Administration → Roles* on the instance, see the names of the roles that should get
   in (e.g. Owner, Admin, Moderator), spelled exactly as the instance spells them. Accounts whose
   role is not listed can't sign in, and that includes every account with no role: to let
   ordinary members see the panel, give them a role on the instance and list it. No role needs any permission: rastreia only reads the account's role.
2. The sign-in app. Register it once (the answer has `client_id` and `client_secret`). It asks for
   `profile` only, and rastreia revokes the token as soon as it has read the role:

```sh
curl -F client_name=rastreia -F scopes=profile \
  -F redirect_uris=https://rastreia.example.org/auth/callback \
  https://example.social/api/v1/apps
```

3. In `config/rastreia.yaml`, and the secret in `panel.env` as `RASTREIA_CLIENT_SECRET=...`:

```yaml
panel:
  sign_in:
    type: mastodon
    mastodon:
      instance: https://example.social
    client_id: ...
    client_secret_env: RASTREIA_CLIENT_SECRET
    roles: [Owner=admin, Admin=admin, Moderator=editor]   # a bare name is a viewer
```

**c. OpenID Connect** (`type: oidc`). In your provider, make a confidential web client with
the redirect URI `https://rastreia.example.org/auth/callback` and a claim with the person's groups
(default `groups`). Then set `panel.sign_in.oidc.issuer`, `client_id`, `client_secret_env` (the
secret in `panel.env`), `roles` (group names this time) and, if the provider needs it to send
the groups, `oidc.scopes: [openid, profile, groups]`. Test the client by signing in after step 4.

**Several providers** (local accounts and an OIDC sign-in side by side, say): goweb's own
providers file, named by `panel.sign_in.providers_file` instead of `type` and the per-provider
keys: `cp auth.example.yaml config/auth.yaml` and set `providers_file: /config/auth.yaml` (compose
mounts `./config` at `/config`); the client's two variables go in `panel.env`.

Sign-in comes from [open/base/goweb](https://gitlab.gutocarvalho.net/open/base/goweb), the same as
the rest of the stack; its README has every option.

### 3. Sources and alert channels

None of these is required for the stack to start; without any channel rastreia records findings
and shows them on the panel, but tells no one. The config file never holds a secret: each setting
that needs one ends in `_env` and names a variable, and the values go in `worker.env`, which only
the worker reads:

```yaml
notifiers:
  mastodon:
    token_env: RASTREIA_MASTODON_TOKEN   # "read the token from $RASTREIA_MASTODON_TOKEN"
```

| Variable (the example's name) | Account | Scopes | For | Required |
|---|---|---|---|---|
| `RASTREIA_WORKER_KEY` | none: `openssl rand -hex 32` | | seals what admins save on the panel (credentials, channels); without it nothing can be saved there | recommended |
| `NVD_API_KEY` | your e-mail on [NVD's form](https://nvd.nist.gov/developers/request-an-api-key) | | NVD's rate limit (a check takes ~1 min instead of ~6) | recommended |
| `GITHUB_TOKEN` | any GitHub account | **none**: a classic token with no scopes, or a fine-grained one with public repositories read-only | GitHub's rate limit for the advisories; a token with any scope fails the panel's test | optional |
| `RASTREIA_MASTODON_TOKEN` | a bot account on any Mastodon instance (no role needed): *Preferences → Development → New application*, then "Your access token" | `write:statuses` | `mastodon` alerts, a DM to `mention` by default | for `mastodon` |
| `RASTREIA_MATTERMOST_WEBHOOK` | Mattermost: *Integrations → Incoming webhooks* (Slack's work too) | | `mattermost` alerts in a channel | for `mattermost` |
| `RASTREIA_SMTP_PASSWORD` | the sending mailbox | | `email` alerts | for `email` |
| `RASTREIA_HEARTBEAT_URL` | a push monitor (Uptime Kuma or anything taking `?status=up\|down&msg=`) | | says every run went well, or why not | optional |
| `VIGIA_CENTRAL_TOKEN` | the central platform, for this install | | [Central platform](#central-platform-optional) | optional |

The names are yours: the config names them, and `worker.env` holds the values. Turn on the
notifiers you use in `config/rastreia.yaml` (the example has Mastodon on, pointing at
`mastodon.example`: change it or set `enabled: false`). Credentials and channels can also be
added later on the panel (Settings → Credentials and Notifications).

**Test each token** before going on:

```sh
# NVD: 200 (a wrong key is refused)
curl -s -o /dev/null -w '%{http_code}\n' -H "apiKey: $NVD_API_KEY" \
  'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-44228'
# GitHub: 200 with "limit": 5000, and the x-oauth-scopes header empty or absent
curl -si -H "Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/rate_limit | grep -iE '^x-oauth-scopes|"limit"' | head -2
# Mastodon bot: 200 and the bot account
curl -s -H "Authorization: Bearer $RASTREIA_MASTODON_TOKEN" https://example.social/api/v1/accounts/verify_credentials
# Mattermost: "ok", and a message in the channel
curl -s -H 'Content-Type: application/json' -d '{"text": "rastreia test"}' "$RASTREIA_MATTERMOST_WEBHOOK"
# heartbeat: the monitor turns green
curl -s "$RASTREIA_HEARTBEAT_URL?status=up&msg=test"
```

After step 4, `docker compose run --rm rastreia-worker --test-notifiers`
sends a fake alert through every enabled notifier.

### 4. Start

First PostgreSQL, then one check with `--init`: it records what is critical today **without
alerting**. Skip it and the worker's first check sends every critical finding of the last 30 days
(`first_run_days`). It reads every source, so it takes a few minutes (more without an NVD key):

```sh
docker compose up -d postgres
docker compose run --rm rastreia-worker --init
docker compose up -d
docker compose logs rastreia rastreia-worker   # "rastreia X listening on :8080" and "rastreia X worker started"
curl -s http://127.0.0.1:8080/healthz # ok
curl -s http://127.0.0.1:8080/readyz     # "not ready" while the database is down
```

PostgreSQL creates rastreia's role and database on its first boot, and rastreia makes its tables at
start. Point your reverse proxy at `127.0.0.1:8080` (`RASTREIA_PORT` in `.env` changes it) for
`panel.base_url`, with `panel.trusted_proxies` set to the proxy's address. Then:

1. With local accounts, make the first administrator. It prints a password once; change it at the
   first sign-in, where TOTP is set up too:

   ```sh
   docker compose exec rastreia /rastreia user add ana admin
   ```

2. Sign in. The panel lists the products; Settings → Schedule shows the worker's pulse and the
   next check (every 6 h at minute 17 until you change it).
3. Make an API token on **API** in the menu (`/api-docs`); see [API](#api).

### Upgrading

Read the [CHANGELOG](CHANGELOG.md), set `RASTREIA_IMAGE` in `.env` to the new release
(`registry.gutocarvalho.net/images/rastreia:X.Y.Z-BUILD`) and run `docker compose up -d`. rastreia
migrates its own tables at start (the panel and the worker can start together: migrations take a
lock). The compose file's default is `latest`; pin the immutable `X.Y.Z-BUILD` in production.

### Settings

- [`config.example.yaml`](config.example.yaml): products, sources, notifiers, heartbeat, daily
  summary, and the panel's settings in its `panel:` section; see
  [The configuration file](#the-configuration-file).
- [`auth.example.yaml`](auth.example.yaml): goweb's providers file, for several sign-ins side by
  side (`panel.sign_in.providers_file: /config/auth.yaml`).
- [`panel.env.example`](panel.env.example): the panel's environment, its two secrets (and
  the optional ones its `*_env` keys name).
- [`worker.env.example`](worker.env.example): the worker's key and the secrets the config names.
- [`.env.example`](.env.example): the database passwords, the image and the host port, read by
  `docker-compose.yml`, which builds `RASTREIA_DB` from them.

The panel (decisions 0014, 0015) reads the `panel:` section of the file `RASTREIA_CONFIG` names
(else `rastreia.yaml`), the same file as the worker, and reads it again every 30 s: `lang`
changes at once, the other keys at the next restart (the log says which). The settings come only
from the file; the environment holds only the rows below without a key (places and secrets) and
the variables the `*_env` keys name. A `*_env` key holds the name of the variable with the
secret: by default the one in the table, else the one its source names (the same NVD key, the
same GitHub token) or any variable outside `RASTREIA_*` and `CVE_WATCH_*`; never another
secret's.

Every process refuses to start while a variable 1.0 no longer reads is set, and names each one
with what to use instead (never its value): a setting's old variable (`RASTREIA_LANG`: set
`panel.lang`; the "Was" column) or one of the old `CVE_WATCH_*` names (`CVE_WATCH_DB`: rename it
to `RASTREIA_DB`). A name your configuration chose is never refused, whatever its prefix (for
example `client_id_env: CVE_WATCH_LOGIN_CLIENT_ID` in a providers file).

| Key in `panel:` | Variable (was, for a key) | Default | What |
|---|---|---|---|
| | `RASTREIA_CONFIG` | | the `rastreia.yaml` with the `panel:` section; also the default of `-c` |
| | `RASTREIA_DB` | `cve-watch.db` | a `postgres://` DSN (compose sets it) or a SQLite file (development); wins over `database` in the config |
| | `RASTREIA_DATA` | the SQLite file's directory | where `users.json`, `tokens.json` and `sessions.json` live; required with PostgreSQL (compose: `/data`) |
| | `RASTREIA_AUTH_DB` | | the panel only: accounts, API tokens and ended sessions in a database instead of `RASTREIA_DATA`, for [several replicas](#several-replicas) |
| | `RASTREIA_LISTEN` | `:8080` | address inside the container; the healthcheck follows it |
| | `RASTREIA_SECRET`, `RASTREIA_AUTH_KEY` | | 32+ characters each, different; changing `SECRET` signs everyone out |
| `base_url` | `RASTREIA_BASE_URL` | | the panel's public address (required) |
| `lang` | `RASTREIA_LANG` | `en` | when the browser asks for neither `pt` nor `en` (live) |
| `family` | `RASTREIA_FAMILY` | `gcn` | the look: `gcn` (red) or `bolha` (yellow), see [VISUAL.md](VISUAL.md) |
| `timezone` | `RASTREIA_TZ` | `UTC` | dates on the pages and where "today" starts |
| `trusted_proxies` | `RASTREIA_TRUSTED_PROXIES` | | the reverse proxy's address, so rate limits see the real client |
| `nvd_api_key_env`, `github_token_env` | `RASTREIA_NVD_API_KEY`, `RASTREIA_GITHUB_TOKEN` | | optional, for the products page's Test button |
| `sign_in.type` | `RASTREIA_AUTH` | `mastodon` | `local`, `mastodon` or `oidc` (step 2) |
| `sign_in.providers_file` | `RASTREIA_AUTH_CONFIG` | | goweb's file of several providers, instead of `type` |
| `sign_in.session_ttl`, `sign_in.sessions_file` | `RASTREIA_SESSION_TTL`, `RASTREIA_SESSIONS_FILE` | `4h`, `$RASTREIA_DATA/sessions.json` | how long a session lasts; the sessions ended by sign-out, so a copied cookie stays refused after a restart |
| `sign_in.global_admins` | `RASTREIA_GLOBAL_ADMINS` | | accounts that are admins whatever their role |
| `sign_in.roles` | `RASTREIA_ROLES` | | mastodon and oidc: `Name=admin`, `Name=editor`, `Name` |
| `sign_in.client_id`, `sign_in.client_secret_env` | `RASTREIA_CLIENT_ID`, `RASTREIA_CLIENT_SECRET` | | the provider's client (step 2) |
| `sign_in.oidc.*`, `sign_in.mastodon.instance` | `RASTREIA_OIDC_*`, `RASTREIA_INSTANCE` | | the provider (step 2) |
| `sign_in.local.users_file`, `sign_in.local.totp_level` | `RASTREIA_USERS_FILE`, `RASTREIA_TOTP_LEVEL` | `$RASTREIA_DATA/users.json`, `admin` | local: the accounts, and who must use TOTP (`viewer`, `editor`, `admin` or `off`) |

The worker reads `RASTREIA_DB`, `RASTREIA_CONFIG`, `RASTREIA_WORKER_KEY` and the variables its
config names (step 3); it checks the `panel:` section's keys and ignores it. Its name on the
central platform is `vigia_central.instance_name` (default the host name; until 1.1 the variable
`RASTREIA_INSTANCE_NAME`, which now stops it at start).

### Other ways to run

**One-shot, with Docker.** Without the worker, from cron or a systemd timer, on a SQLite file
(the image is public: pulling needs no account):

```sh
mkdir -p /srv/rastreia && chown 65532 /srv/rastreia
cp config.example.yaml /srv/rastreia/rastreia.yaml   # set database: /data/cve-watch.db
docker run --rm --env-file worker.env -v /srv/rastreia:/data \
  registry.gutocarvalho.net/images/rastreia:X.Y.Z-BUILD -c /data/rastreia.yaml --dry-run --since 30d
```

With the worker up, use the one-shot only with `--dry-run` (two fetchers could send the same alert
twice).

**Kubernetes.** [`deploy/k8s.yaml`](deploy/k8s.yaml) has the panel in two replicas and one worker, with
their probes (`/livez`, `/readyz`), limits and a `PodDisruptionBudget`. Its first lines list the ConfigMap and the
Secrets it expects; you provide PostgreSQL and the route. The accounts and sessions are in the
database ([Several replicas](#several-replicas)), so no volume is needed.

#### Several replicas

The panel can run more than once when nothing it needs is in `/data`. Give it a PostgreSQL role
of its own, so the worker cannot touch the accounts, and set `RASTREIA_AUTH_DB` in the panel's
environment only:

```sql
CREATE ROLE rastreia_auth LOGIN PASSWORD '...';
GRANT CONNECT ON DATABASE rastreia TO rastreia_auth;
\c rastreia
CREATE SCHEMA auth AUTHORIZATION rastreia_auth;
ALTER ROLE rastreia_auth SET search_path = auth;
```

`RASTREIA_AUTH_DB=postgres://rastreia_auth:...@postgres:5432/rastreia?sslmode=disable`. Start one
panel first, with `/data` still mounted and the old one stopped: it takes in the accounts, tokens
and ended sessions it finds there, and from then on uses only the database (`RASTREIA_DATA` still
has to be set; the folder may be missing). The files stay as they were: going back to them brings
back an account disabled or a token revoked since. The worker stays at one.

**Outside a container: not recommended.** rastreia is made and tested for containers, with Docker
Compose or Kubernetes. `go build -o rastreia .` gives a binary for development; as an installation
it is not tested, and the container's isolation (read-only, no privileges) is lost.

## API

The panel's data as JSON, for scripts and agents, and a few writes (decision 0011): products made
outside the config file, and "check now". Everything is under `/api/v1` on the panel's own
address, on goweb's API standard (its `api` package and decision 0009), shared with the rest of
the stack. **The contract is [`openapi.yaml`](openapi.yaml)** (OpenAPI 3.1), served at
`/api/v1/openapi.json`; a test fails if a route is missing from it or it lists one that does not
exist.

### Getting a token

Open **API** in the menu (`/api-docs`). The page documents every route from the contract, always,
signed in or not. Signed in, the same page makes a token (`cve-watch_...`, with a name you pick),
for 1, 7 or 30 days, shows it once, and lists and revokes your own tokens. Send it as
`Authorization: Bearer cve-watch_...`. A signed-in browser session also reads the API (so the URLs
open in a browser), but **never writes**.

There are two kinds of token:
- **Personal**: made on `/api-docs`, read only, as the person who made it (goweb decision 0014).
- **Service**: made on the server, one per consumer (a script, Terraform, an MCP server). It can
  hold write scopes and last longer, and shows as `token:<name>` on what it changes. It prints
  once: send it straight to your vault, never to the terminal or a file. The file keeps only a
  hash, so a lost token is revoked and made again, never recovered. Without `--days` it never
  expires.

```sh
# read only
docker compose exec -T rastreia /rastreia token add reports --days 365 --by ana | your-vault-cli store RASTREIA_TOKEN
# also writes: name every scope, read included (a token with scopes reads only if it holds read)
docker compose exec -T rastreia /rastreia token add terraform --days 90 --by ana \
  --scope read --scope products:write --scope checks:write | your-vault-cli store RASTREIA_TF_TOKEN
docker compose exec rastreia /rastreia token list          # id, name, scopes, created, expires, last used
docker compose exec rastreia /rastreia token revoke <id>   # stops working at once
```

| Scope | Lets the token |
|---|---|
| `read` (every token without scopes, and personal ones) | read every route below |
| `products:write` | add, change and remove products made on the web (never the config file's) |
| `checks:write` | queue a check now |

### Endpoints

| | |
|---|---|
| `GET /api/v1/openapi.json` | The contract (OpenAPI 3.1), public; `/api-docs` shows it for people |
| `GET /api/v1/health` | Health in goweb's common format (`app`, `version`, `status` ok/degraded/down, `checks`: `last_check`, `source:<name>`), plus the last check, each source over the last 24 h and the last NVD read |
| `GET /api/v1/findings?days=30&product=&q=&kev=1&open=1` | Critical findings: id, product, summary, score, KEV, fixed versions, Debian status, sources, links, dates, why it was sent |
| `GET /api/v1/pending?product=&q=` | CVEs NVD has not analysed yet, highest publisher score first, with the count per product and when NVD was last read |
| `GET /api/v1/cve/{id}` | One CVE (or GHSA): its finding and/or its pending entry; 404 when rastreia has neither |
| `GET /api/v1/products?days=30` | Every watched product: origin (file or web), paused, how it is searched, findings in the window |
| `GET /api/v1/products/{name}` | One product, every field (name URL-encoded: `QEMU%20%2F%20KVM`; case does not matter) |
| `POST /api/v1/products` | `products:write`. Add a product (201); stored as "web", by `token:<name>`; its first check records, does not alert |
| `PUT /api/v1/products/{name}` | `products:write`. Replace a web product's settings, `paused` included (200); the name does not change |
| `DELETE /api/v1/products/{name}` | `products:write`. Remove a web product (204); its findings stay |
| `POST /api/v1/checks` | `checks:write`. Queue a check now (202); the worker runs it, one at a time |
| `GET /api/v1/runs?limit=` | The latest checks, newest first (when, ok, error count, sources, counts), and the schedule |
| `GET /api/v1/config` | The config file as the worker last saw it: format, products, when it was read, the last refusal |

Product bodies are one JSON object with known fields only (`name`, `note`, `paused`, `cpes`,
`keywords`, `github_repos`, `kev`, `include`, `exclude`, `debian_packages`, `cna`), checked by the
panel's rules. Lists take `limit` (1 to 200, default 50) and `offset`, and say the `total`; `days`
is 1 to 365 (default 30). Times are RFC 3339 in UTC (`null` when unknown). Text from the sources
is JSON-escaped data. Answers are never cached (`no-store`).

### Errors

Errors come as `{"error": "code", "message": "..."}` (goweb's standard body; programs read
`error`, the message is for people and 401 and 403 leave it out), plus `fields` when a body is
invalid. Successful answers carry the app's `version`. An unknown path under `/api/` answers a
JSON 404 (405 for a wrong method).

| Status | Code | |
|---|---|---|
| 400 | `bad_parameter`, `bad_id` | A query parameter out of range, a body that is not a JSON product, an id that is not a CVE or GHSA |
| 401 | `unauthorized` | No token, or a bad, expired or revoked one |
| 403 | `forbidden` | The token lacks the route's scope, or a browser session tried to write |
| 404 | `not_found` | No such CVE, product or route |
| 405 | `method_not_allowed` | The route exists with another method |
| 409 | `managed_by_file` | The product comes from the config file: change it there |
| 409 | `name_taken` | A web product with that name already exists |
| 409 | `already_queued` | A check asked for by hand is already waiting or running |
| 422 | `invalid` | The body parsed but a field is wrong; `fields` says which |
| 429 | `too_many_attempts` | Too many bad tokens from one address |
| 500 | `internal` | Something failed on the server (the log says what); try again |
| 503 | `unavailable` | The tokens file can't be read; try again |

Behind a proxy, set `panel.trusted_proxies` so the bad-token limit counts each client, not the
proxy.

### Examples

```sh
TOKEN=cve-watch_...         # from /api-docs, kept in your vault
API=https://rastreia.example.org/api/v1

curl -s -H "Authorization: Bearer $TOKEN" "$API/findings?days=7"
curl -s -H "Authorization: Bearer $TOKEN" "$API/pending?product=nginx"
curl -s -H "Authorization: Bearer $TOKEN" $API/cve/CVE-2021-44228
curl -s -H "Authorization: Bearer $TOKEN" $API/health

# a product made on the web (a token with products:write)
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name": "Example app", "github_repos": ["example/app"], "keywords": ["example-app"]}' $API/products

# check now (checks:write)
curl -s -X POST -H "Authorization: Bearer $TOKEN" $API/checks
```

## The configuration file

`rastreia.yaml` (decision 0010) holds the products, sources, notifiers, the panel and the rest;
secrets never go in it. It is YAML, named `.yaml` or `.yml`: since 1.0 a `.toml` file is refused
with how to convert it (a 0.25 image's `rastreia config import config.toml > rastreia.yaml`, once).
Unknown keys, bad regexes and a `*_env` value that is not a variable name (or is an old
`CVE_WATCH_*` name) are refused when the file loads, naming what is wrong.

```sh
rastreia config check rastreia.yaml   # what the worker would say about the file
```

The panel reads its `panel:` section from the same file (see [Settings](#settings)). The worker reads the file again when it changes, between jobs: a pipeline can write it and the
next tick (30 s) takes it, with no restart. A file that does not load is refused and logged once,
and the config in force stays; across a restart too, when `RASTREIA_DB` is set: the worker
keeps the last accepted file in the database and starts on it. Only `database` and the default
schedule's time zone are read at start. Write the file atomically (to a temporary name, then
`mv`), and in a container mount its directory, not the file itself (a mounted file keeps the old
content after an `mv`). Products from the file show on the panel after the worker takes it.

## Heartbeat (optional, recommended)

A security watcher that dies quietly can be read as "nothing critical". With a heartbeat configured, every
real run pings a URL: `up` on success, or `down` with the reason when a source or a notifier fails. A source
that is only down for now (a timeout, a network error, HTTP 429 or 5xx after every retry) is not a failure:
the run reports `up`, names the source in the message, and searches the same window again next time; the
worker also sends a "source unavailable" notice. Create a
**push monitor** in Uptime Kuma with an interval a bit longer than your schedule (e.g. 7 h for a 6 h cron),
and export its URL. Without a `heartbeat` section, rastreia runs without one.

## Central platform (optional)

rastreia works on its own. To also see its findings on a central platform such as
[vigia.one](https://app.vigia.one), with other tools' data, per organization, add:

```yaml
vigia_central:
  url: https://app.vigia.one
  token_env: VIGIA_CENTRAL_TOKEN   # the installation's token, made on the platform
  instance_name: rastreia-prod     # optional: the worker's name there (default the host's name)
```

Each critical finding is queued in the database when it is stored, and the worker sends the
queue, retrying while the platform is away. Alerts don't change: they go out once, whatever the
platform does. `rastreia report-all -c rastreia.yaml` queues every finding already stored (the
first time). A change takes effect when the worker restarts. Only the Go version sends.

## Daily summary (optional)

Silence is ambiguous: no alert can mean "nothing critical" or "the watcher is broken". Run
`--daily-summary` once a day and it looks at the previous day, in the `daily_summary` time zone:

| Previous day | Message |
|---|---|
| a critical alert was sent | none (the alert already said it) |
| no alert, every check succeeded | "No critical security problems were found on {date} ({runs} checks)." |
| no alert, some check failed | "could not confirm {date}: {failed} of {runs} checks failed" |
| no check ran | "did not run on {date}" |

Then, even on a day with alerts, how many CVEs NVD has not analysed yet were first listed that day, per
product ("- nginx: 16", counts only), and one link to them on the panel; set `panel_url` for the link.

It reads the run log that normal runs keep (last 14 days), so it fetches nothing and is
cheap. The texts are configurable, so the summary can be in any language. With the worker, the
summary is part of the schedule (Settings → Schedule).

## Usage

```sh
rastreia -c rastreia.yaml --dry-run --since 30d   # print what would be sent; writes nothing
rastreia -c rastreia.yaml --test-notifiers        # send a fake alert through every enabled notifier
rastreia -c rastreia.yaml --init                  # first run: record current findings, send nothing
rastreia -c rastreia.yaml                         # normal run
rastreia -c rastreia.yaml --daily-summary         # once a day: report on yesterday (add --dry-run to print)
rastreia worker -c rastreia.yaml                  # the schedule and the queue (replaces cron)
rastreia serve                                    # the panel (panel: in $RASTREIA_CONFIG, else rastreia.yaml)
```

Without `--since`, a run looks back from the previous run, with two days of overlap because NVD scores arrive
late. The first run looks back `first_run_days`. The exit code is `0` on success and `1` when a source or a
notifier failed (a source that is only unavailable for now does not count: see Heartbeat). If configured, the heartbeat then reports `down` with the reason.

### Scheduling

`rastreia worker -c rastreia.yaml` runs all the time (its own container, no published port): it
keeps the schedule in the database, queues the due checks and the daily summary, and runs them. The
schedule is changed on the panel (Settings → Schedule): every 1, 3, 6, 12 or 24 hours at a given
minute, the summary hour and time zone, holding alerts for maintenance, and "check now". The first
start writes the default (every 6 h at minute 17, summary at 10:00) and runs a check at once
when none has run yet. See [`docker-compose.yml`](docker-compose.yml) and decision
[0004](docs/decisions/0004-worker-and-queue.md).

The one-shot `rastreia -c rastreia.yaml [--dry-run]` still works; with the worker up, use it only
with `--dry-run` (two fetchers could send the same alert twice).

### Notification channels

Settings → Notifications lists the channels alerts go to: Mastodon (a DM or post from a bot
account), Mattermost (or a Slack-compatible incoming webhook) and e-mail. Each one picks what it
receives (critical alerts, the daily summary, a notice when a check fails), can send a test, and
logs every delivery. Secrets are sealed for the worker and never shown back. While no channel exists
there, the notifiers in the config file are used; "Import from the config file" turns them into channels.
Kinds are declared as data, so adding Slack, Telegram, ntfy or a signed webhook needs no new page
(decision [0006](docs/decisions/0006-notification-channels.md)).

### Credentials

The NVD API key and a GitHub token (both optional; they lift the sources' rate limits) can be saved
on the panel, Settings → Credentials. What is typed is sealed with the worker's public key: only the
worker, which holds `RASTREIA_WORKER_KEY` (64 hex characters, e.g. `openssl rand -hex 32`), can
read it; the panel and its pages cannot. Saved credentials win over the worker's `*_env` variables.
Use a GitHub token with no scopes: one with any scope fails the test. Decision
[0005](docs/decisions/0005-sealed-secrets.md).

### Panel

`rastreia serve` reads the same database and serves a panel in Portuguese and English: findings
by period (today, 7 and 30 days, 6 months, 1 year), per product, with KEV, fix and Debian status, the health
of each source and, at the end, the CVEs NVD has not analysed yet, grouped by product (10 each; the product
filter shows all of them, 25 a page).

**Products on the web.** Editors and administrators add products on `/products` instead of editing
the config file: a form with CPEs (and a search in the NVD CPE dictionary), keywords, GitHub repos,
Debian packages and the KEV/include/exclude regexes, a **Test** button that runs the sources for the
last 119 days without storing anything, and the equivalent config block. The checker merges
them into every run; a new product's first run records what exists without alerting. Products in
the config file stay there and are read-only on the web; a name in the file always wins.

Every page needs a signed-in viewer (see [Install, step 2](#2-sign-in-local-accounts-mastodon-or-oidc)).
Local accounts are managed with `rastreia user add|passwd|level|disable|enable|totp-reset|delete|list`,
and by administrators on `/admin/users`. The health check, the stylesheet and the release notes stay public.

## Configuring products

Each entry under `products` is plain data:

```yaml
products:
  - name: Rancher                          # label used in alerts
    cpes: [cpe:2.3:a:suse:rancher]         # NVD product identifiers (prefix match)
    keywords: []                           # NVD free-text search, for products without a CPE
    github_repos: [rancher/rancher]        # repositories whose security advisories are read
    kev: [Rancher]                         # regexes on "vendor product" in CISA KEV
    include: []                            # regexes; if set, the description must match one
    exclude: []                            # regexes; matching descriptions are dropped
    debian_packages: []                    # Debian source packages for the "fix: debian ..." part
    cna: []                                # who publishes its CVEs (NVD sourceIdentifier), for the "not analysed yet" list
    min_score: 9                           # alert from this CVSS score (1 to 9); below 9 the alert says "high"
    before_analysis: false                 # also alert on CVEs NVD has not analysed yet
```

**High-severity alerts for the products that matter most.** NVD can take weeks to tie a CVE to a product, and
until then the CPE and severity searches cannot see it. For a base component (the C library, the TLS library,
the SSH server) set `min_score: 7` and `before_analysis: true`: rastreia then alerts on the score the CVE was
published with. Set `cna` to the project's own identifier when it publishes its CVEs, so only those count;
without `cna`, any unanalysed CVE that names the product does, and `exclude` drops the ones about other
software. Do not use `before_analysis` for the Linux kernel: its project publishes hundreds of scored CVEs a
month. Both keys are set in the file only. A new or changed value starts silent: the first check records what
is already published, and alerts begin with what comes later.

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

Notification kinds are declared in [open/base/goweb](https://gitlab.gutocarvalho.net/open/base/goweb)'s
`notify` package (a `Kind` and its transport), then here a case in `Channel.Send`
(`internal/watch/notify.go`) and a sample in `kindSamples`; `TestKindsContract` must pass. The
panel's form is built from the kind's fields, so a new kind needs no page. See rule 10 in
[AGENTS.md](AGENTS.md) and decisions 0006 and 0007.

## State

One database keeps every critical finding with its details, what was sent and when, the run log, the
schedule and queue, credentials and channels. In production it is PostgreSQL: `RASTREIA_DB` holds the DSN
(it wins over `database` in the config file, so the password never goes in the file) and `RASTREIA_DATA` the
directory of accounts and API tokens. Without it, a SQLite file (`database`, default `cve-watch.db`; WAL
mode lets the checker and the panel use it at once). If `state_file` points to the Python version's
`state.json`, the first run imports it once. Run with `--init` on a new database to record what exists
today without alerting.

To move from SQLite to PostgreSQL (decision 0009): stop the worker and the panel, back up the file, then
`RASTREIA_DB=postgres://... rastreia db import /data/cve-watch.db` into a fresh database. It copies every
table in one transaction, prints the rows read and written per table, and refuses a database that already
has data. The SQLite file is only read: going back is starting the old image with the old settings.

Back up the PostgreSQL database and, without `RASTREIA_AUTH_DB`, `./data/rastreia` (accounts, tokens and ended sessions). `docker compose down -v`
does not remove `./data`: delete it yourself to start over.

## Limitations

- It tells you that a critical vulnerability exists and where it is fixed, not whether **your** version is
  affected. Comparing against the versions you run is on the roadmap.
- Vendor kernels such as Proxmox's (based on Ubuntu's) are not in the Debian tracker, so the Debian line only
  applies to stock Debian systems.
- Coverage is as good as the sources: very new CVEs may not have a CPE or a score yet. GitHub advisories and
  KEV usually fill that gap, and the panel lists the ones NVD has not analysed (matched by name, so it has
  some noise: "Docker" also catches tools that ship a Docker image).
- Alerts use NVD's CVSS v3 severity filter: a CVE rated critical only in CVSS v4 does not alert.

## Architecture

```
NVD, CISA KEV, GitHub advisories, Debian tracker
        │  (outbound HTTPS, every few hours)
        ▼
  rastreia worker ──▶ Mastodon / Mattermost / Slack / ntfy / e-mail, heartbeat URL
        │      └────▶ vigia (optional, findings and each check)
        ▼
    PostgreSQL  ◀── rastreia serve (panel + /api/v1) ◀── people (sign-in) and API tokens
```

Go, one binary with two jobs, server-rendered pages with no JavaScript, and shared code from
[goweb](https://gitlab.gutocarvalho.net/open/base/goweb) (sign-in, API tokens, the job queue, sealed
secrets, notification transports, PostgreSQL) and the look from
[open/base/ui](https://gitlab.gutocarvalho.net/open/base/ui). The panel never runs a source or a
notifier and never holds their secrets: it writes the schedule and queues jobs, and the worker runs
them (decisions [0004](docs/decisions/0004-worker-and-queue.md) and
[0005](docs/decisions/0005-sealed-secrets.md)).

## Testing and security

GitLab CI ([`.gitlab-ci.yml`](.gitlab-ci.yml)) runs on every push and merge request:

- Blocking: `test` (`go vet`, `gofmt`, the Go tests and `govulncheck`); `betterleaks` and `trufflehog` (secrets committed to the repository) and `trivy`
  (critical vulnerabilities with a fix, secrets, misconfigurations), from the shared security stage
  in `open/base/ci-templates` (file `security.yml`, on `main` and merge requests).
- Informative (reported, not blocking): `semgrep`, `yamllint` and `poutine` (security of the CI
  pipeline itself).

The tests use no network (fake upstreams). Besides open/base/goweb, the direct Go dependency is `go.yaml.in/yaml/v4`;
`modernc.org/sqlite` and pgx come through goweb; all are checked by `govulncheck`. On `main`, CI builds and publishes the image.

**What is inside: the SBOM.** Each image carries the list of the packages and Go modules in it (SPDX), one per
platform, attached in the registry. To read it without pulling the image:

```sh
docker buildx imagetools inspect registry.gutocarvalho.net/images/rastreia:latest \
  --format '{{json (index .SBOM "linux/amd64").SPDX}}' > rastreia.spdx.json
```

`trivy sbom rastreia.spdx.json` lists the vulnerabilities known today in the Go modules. For the packages of the base
image too, scan the image itself: `trivy image registry.gutocarvalho.net/images/rastreia:latest`.

Please report vulnerabilities to contato@gutocarvalho.net.

## Development

```sh
go test -p 1 ./...
# the same on PostgreSQL, with a throwaway server:
docker run -d --name pg -e POSTGRES_HOST_AUTH_METHOD=trust -p 127.0.0.1:55432:5432 postgres:17-alpine
GOWEB_TEST_POSTGRES='postgres://postgres@127.0.0.1:55432/postgres?sslmode=disable' GOWEB_TEST_BACKEND=postgres go test -p 1 ./...
```

[`AGENTS.md`](AGENTS.md) is the guide for changing rastreia, by hand or with a coding agent: the
commands, a map of the code and the rules a change must keep, with the tests that guard each one.

Before opening a merge request, run `scripts/pre-pr.sh`: it runs every check of the pipeline
locally, with only Docker and git. [CONTRIBUTING.md](CONTRIBUTING.md) has the rest.

## Versions

`X.Y.Z-BUILD`: `X.Y.Z` in `VERSION`, `BUILD` the pipeline number. The image is
`registry.gutocarvalho.net/images/rastreia:X.Y.Z-BUILD` (public; also tagged `X.Y.Z` and
`latest`); pin `X.Y.Z-BUILD` in production. What changed in each one: [CHANGELOG](CHANGELOG.md).

The panel shows the running version at the top and, in the footer, where it runs. Once a day it looks
up the latest one in the public repository and registry and tells the administrators, on the page,
when there is a new version. Nothing about the installation is sent; `panel.updates.check: false` in
`rastreia.yaml` turns it off.

## Metrics and logs

The pages link to [Relata](https://relata.gutocarvalho.net), to report a problem or ask for a feature: plain links with
the app's name and version, and nothing is sent until a click. `panel.feedback.show: false` takes them off, `panel.feedback.url` names
another Relata.

With `panel.metrics.listen` set in `rastreia.yaml` (`127.0.0.1:9090`; in a container `":9090"`), the panel answers `GET /metrics` on that port, in the Prometheus text
format: `http_requests_total` and `http_request_duration_seconds` by route pattern,
`app_health_status` (each check of `/api/v1/health`: 0 ok, 1 degraded, 2 down),
`app_health_last_ok_timestamp_seconds`, `app_info`. It asks for no token: publish the port on
127.0.0.1 only and never forward it from the reverse proxy.

The log is one JSON object per line on stderr, plain text on a terminal.

## License

[MIT](LICENSE)
