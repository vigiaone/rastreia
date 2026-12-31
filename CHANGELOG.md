# Changelog

All notable changes to rastreia (cve-watch until 0.16). Versions follow [SemVer](https://semver.org/).


## 1.8.1 — 2026-12-31

### Changed
- "Report a problem" is quieter: a line of text with two links above the footer, no longer a box, and a plain button at
  the top. ui 0.9.0.

## 1.8.0 — 2026-12-30

### Added
- "Report a problem" in the header, and a block above the footer to report a problem or ask for a feature on
  [Relata](https://relata.gutocarvalho.net), where an e-mail address is enough. The sign-in page has them too.
  They are links with the app's name and version, and nothing is sent until a click. `panel.feedback.show: false` takes them
  off and `panel.feedback.url` names another Relata.

### Changed
- The menu is in two lines, as in the central panel: API, release notes, account and language at the top; the sections
  on a line of their own below, which stays in sight while the page scrolls. "Report a problem" is at its end.
- goweb 0.56.0 and the family's ui 0.8.0.

## 1.7.0 — 2026-12-30

### Added
- `min_score` on a product: alert from a lower CVSS score than 9. Those alerts say "high-severity", with
  a warning sign instead of the siren, and never count as critical.
- `before_analysis` on a product: alert on CVEs NVD has not analysed yet, on the score they were published
  with. Until now those only showed on the panel, sometimes for weeks.
- Both start silent: the first check with a new value records what is already published.
- The products page and the API (`min_score`, `before_analysis`, read-only) show what each product uses.

Nothing changes for products that set neither.

## 1.6.2 — 2026-12-27

### Changed
- The small label above the titles reads "vigia · rastreia", as in every module of the family; it named the
  site that runs rastreia for its authors. The texts speak of your stack, not of ours.

## 1.6.1 — 2026-12-27

### Changed
- The running version sits under the name at the top, aligned to its right end (open/base/ui 0.6.2).

## 1.6.0 — 2026-12-27

### Added
- The running version beside the name at the top of every page, and in the footer where rastreia runs
  (Kubernetes, Docker, Podman or directly on the machine).
- Administrators see a notice at the top when a new version is out. The panel looks it up once a day
  in the public repository and registry, and sends nothing about the installation;
  `panel.updates.check: false` turns it off (goweb 0.41, its decision 0022).

## 1.5.0 — 2026-12-27

### Added
- With `vigia_central`, each report says where rastreia runs (Kubernetes, Docker, Podman or directly on
  the machine), which it finds out by itself (goweb 0.40).

### Changed
- The README says it: rastreia is made and tested for containers, and running the binary directly on a
  machine is not recommended.

## 1.4.1 — 2026-12-25

### Added
- The panel says what the module uses to do its work, with links: NVD, CISA KEV, GitHub Advisories
  and the Debian Security Tracker.

## 1.4.0 — 2026-12-23

### Added
- The panel can run more than one replica: with `RASTREIA_AUTH_DB` the accounts, API tokens, ended
  sessions and failed sign-ins are in a database instead of files in `/data`. What the files hold
  is taken in at the first start. Without the variable nothing changes.

## 1.3.0 — 2026-12-22

### Added
- `/livez` and `/readyz`, for Kubernetes: the first says the process answers, the second that it
  can take requests (its database answers and it is not stopping). `/healthz` stays as it was.

### Fixed
- Stopping or updating the app no longer cuts the requests it was still answering.

## 1.2.1 — 2026-12-22

### Fixed
- `/metrics` names only the fixed sources (`nvd`, `kev`, `ghsa`). A failed web product put its
  name, typed on the panel, in the `check` label; those failures are now `source:web_products`,
  and any other source or notifier is `source:other`. `GET /api/v1/health` is unchanged.

## 1.2.0 — 2026-12-22

### Added
- **`/metrics` for Prometheus**, on a port of its own: `panel.metrics.listen` in `rastreia.yaml` (e.g. `":9090"`), off
  when left out. It has the requests by route and the checks of `/api/v1/health`
  (`app_health_status`: 0 ok, 1 degraded, 2 down). It asks for no token, so publish it on
  127.0.0.1 only; the app's own port never has it. The worker opens none.

### Changed
- The server and the worker log one JSON object per line (`time`, `level`, `msg`, `app`, `version`) when the
  output is not a terminal; a panic and a failed start are level ERROR. The commands keep plain text.
- goweb 0.32.1 (its decision 0018), Go 1.27.

## 1.1.0 — 2026-12-22

The worker's name on the central platform moves into `rastreia.yaml`, and the repository's files
take go-app-template's names (its decision 0004: one name per app). Settings, accounts, sessions,
API tokens and data are untouched.

### Changed
- **`vigia_central.instance_name`** is the worker's name on the central platform (default, as
  before, the host's name; an empty value counts as left out). It is read at start: a changed
  name waits for a restart, as `url` and `token_env` do.
- **`RASTREIA_INSTANCE_NAME` stops the process at start** (exit 2) when set and not empty:
  `RASTREIA_INSTANCE_NAME is no longer read: set vigia_central.instance_name in rastreia.yaml`
  (never the value), like every former setting variable since 1.0. `CVE_WATCH_INSTANCE_NAME`
  now points at the key too.
- `rastreia.env.example` is now `panel.env.example`, and compose reads `panel.env`.
- New `auth.example.yaml`: goweb's providers file (local accounts and an OIDC provider side by
  side), for `panel.sign_in.providers_file: /config/auth.yaml`; `TestAuthExample` loads it.
- `docker-compose.yml`: `./config` is mounted read-only at `/config` (was `/etc/rastreia`) in
  both containers, each with `RASTREIA_CONFIG=/config/rastreia.yaml`; the worker's service is
  `rastreia-worker` (was `worker`), like its container, and no longer needs `-c`. Commands:
  `docker compose run --rm rastreia-worker --init` (or `--test-notifiers`).
- No default path in the code changed: the config is `$RASTREIA_CONFIG`, else `rastreia.yaml`.

### Upgrading

Before deploying, on every host that runs the worker or the one-shot checker, look for the
variable (names only, never the values):

```sh
grep -l '^RASTREIA_INSTANCE_NAME=' /etc/cve-watch/*.env
```

If a file has it, copy its value into `rastreia.yaml` and delete the line from the env file:

```yaml
vigia_central:
  url: https://app.vigia.one
  token_env: VIGIA_CENTRAL_TOKEN
  instance_name: <the value it had>
```

If no file has it, nothing must change: the worker keeps using the host's name (in a container,
the container's hostname, unless `--hostname` sets one).

A compose install from this repository: `mv rastreia.env panel.env`, and change any provider file
path in `config/rastreia.yaml` to `/config/...` (the mount moved from `/etc/rastreia`). Moving a
host to `/etc/rastreia/config/` (decision 0004) is a setup-script change: the binary reads only
`RASTREIA_CONFIG`, `-c` and the paths in the file.


## 1.0.0 — 2026-12-21

**Breaking.** The settings live only in `rastreia.yaml`, the old `CVE_WATCH_*` names and the TOML
format are gone (decision 0015). A variable 1.0 no longer reads stops the process at start,
naming what to use instead, so nothing is silently ignored. Accounts, sessions, API tokens and
data are untouched.

### Breaking
- **The panel's settings come only from the `panel:` section** of the file `RASTREIA_CONFIG`
  names (else `rastreia.yaml`), for `serve` and the `user` and `token` commands; a key the file
  leaves out takes its default, never a variable. The environment keeps `RASTREIA_LISTEN`,
  `RASTREIA_DATA`, `RASTREIA_DB`, `RASTREIA_CONFIG`, the secrets (`RASTREIA_SECRET`,
  `RASTREIA_AUTH_KEY`, the worker's `RASTREIA_WORKER_KEY`, and the variables the `*_env` keys
  name: by default `RASTREIA_NVD_API_KEY`, `RASTREIA_GITHUB_TOKEN`, `RASTREIA_CLIENT_SECRET`) and
  `RASTREIA_INSTANCE_NAME`.
- **Every command except `-healthcheck` refuses to start (exit 2)** while one of these is set:
  a setting's variable (`RASTREIA_BASE_URL`, `RASTREIA_LANG`, `RASTREIA_FAMILY`, `RASTREIA_TZ`,
  `RASTREIA_TRUSTED_PROXIES`, `RASTREIA_AUTH`, `RASTREIA_AUTH_CONFIG`, `RASTREIA_SESSION_TTL`,
  `RASTREIA_SESSIONS_FILE`, `RASTREIA_GLOBAL_ADMINS`, `RASTREIA_ROLES`, `RASTREIA_CLIENT_ID`,
  `RASTREIA_OIDC_*`, `RASTREIA_INSTANCE`, `RASTREIA_USERS_FILE`, `RASTREIA_TOTP_LEVEL`): "set
  `panel.<key>` in rastreia.yaml"; or one of the `CVE_WATCH_*` names rastreia read up to 0.25:
  "rename it to `RASTREIA_<same suffix>`" (or the key, for a setting). Every one is listed at
  once, never with its value; an old name is refused even next to its new one. Names your
  configuration chose are not touched (`client_id_env: CVE_WATCH_LOGIN_CLIENT_ID` in a providers
  file, `token_env: CVEWATCH_MASTODON_TOKEN`); a `*_env` key naming one of the old names is
  refused when the file loads.
- **TOML is no longer read.** A `.toml` file fails at once with how to convert it; `rastreia config
  import`, `config.example.toml` and the BurntSushi/toml dependency are removed. `-c` defaults to
  `RASTREIA_CONFIG`, else `rastreia.yaml` (was `config.toml`).

### Changed
- `rastreia user` and `rastreia token` errors name the file's keys (`panel.sign_in.local.totp_level`), as `serve` does.
- The examples name the worker's secrets `RASTREIA_MASTODON_TOKEN`, `RASTREIA_MATTERMOST_WEBHOOK`,
  `RASTREIA_SMTP_PASSWORD` and `RASTREIA_HEARTBEAT_URL` (were `CVEWATCH_*`). Only the examples:
  your file's `*_env` values keep working as they are.
- `/api/v1/config`'s `format` is always `yaml`.

### Kept
- The API token prefix `cve-watch_` (every issued token keeps working), the cookies
  `__Host-rastreia*` and `cve-watch-lang`, `users.json`, `tokens.json`, `sessions.json`, the
  provider ids and the TOTP sealing key (from `RASTREIA_AUTH_KEY`): `TestProductionIdentity`,
  against 0.24.3's own sign-in. The default SQLite file `cve-watch.db`
  (`TestDefaultDatabaseName`), the tables and the PostgreSQL migration `rastreia-1`
  (`TestStoreNames`, both databases), the notifiers' idempotency keys `cve-watch-*`
  (`testdata/notifier-requests.golden`).
- `RASTREIA_INSTANCE_NAME` (the worker's name on the central platform) stays a variable for
  now; it becomes a key in a later release.

### Upgrading

From 0.25 with the settings already in `panel:` (production since 2026-12-21), nothing must change;
check first, names only:

```sh
cut -d= -f1 /etc/cve-watch/*.env | grep -E '^CVE_WATCH_|^RASTREIA_(BASE_URL|LANG|FAMILY|TZ|TRUSTED_PROXIES|AUTH|AUTH_CONFIG|SESSION_TTL|SESSIONS_FILE|GLOBAL_ADMINS|ROLES|CLIENT_ID|OIDC_.*|INSTANCE|USERS_FILE|TOTP_LEVEL)$'
```

and that no `*_env` key in the file names an old variable (1.0 refuses that file, and the last
good copy 0.25 kept is the same body; this must print nothing):

```sh
grep -nE '_env: *"?CVE_WATCH_' /etc/cve-watch/conf/rastreia.yaml
```

The first may print only `CVE_WATCH_LOGIN_CLIENT_ID` and `CVE_WATCH_LOGIN_CLIENT_SECRET`,
names `auth.yaml` chose: they keep working. Rename them, if you want, together with its
`client_id_env`/`client_secret_env` (to `RASTREIA_LOGIN_CLIENT_ID`/`RASTREIA_LOGIN_CLIENT_SECRET`;
the provider ids `local` and `vigia` must stay).

From an older setup:

1. Every `CVE_WATCH_<X>` your environment sets: a place or a secret (`DB`, `DATA`, `LISTEN`,
   `SECRET`, `AUTH_KEY`, `WORKER_KEY`, `INSTANCE_NAME`, `NVD_API_KEY`, `GITHUB_TOKEN`,
   `CLIENT_SECRET`) becomes `RASTREIA_<X>`; a setting goes to its key in `panel:` (README >
   Settings has the table).
2. Every setting still set as a `RASTREIA_*` variable moves to its key in `panel:`.
3. A `config.toml`: convert it once with a 0.25 image, `rastreia config import config.toml >
   rastreia.yaml`, and point `-c`/`RASTREIA_CONFIG` at the `.yaml`.
4. A start that still finds one prints, for example:
   `CVE_WATCH_DB is no longer read: rename it to RASTREIA_DB` or
   `RASTREIA_LANG is no longer read: set panel.lang in rastreia.yaml`.


## 0.25.0 — 2026-12-21

**Nothing to change to upgrade: today's variables keep working.** The panel can now take its
settings from `rastreia.yaml`, and the variables are `RASTREIA_*` (decision 0014).

### Added
- **The panel reads `rastreia.yaml`** (the go-app-template's rule 2, YAML first): with
  `RASTREIA_CONFIG` set, `rastreia serve` and the `user` and `token` commands read the `panel:`
  section of the same file the worker reads. Each key stands for one variable (README >
  Settings); a key the file sets wins, and until 1.0 the variable fills a key the file leaves
  out (the start log lists those). Strict: unknown keys are refused, by the worker too, and
  errors name the key, never the value. Without `RASTREIA_CONFIG` nothing changes.
- The panel reads the file again every 30 s: `lang` changes at once, the other keys log
  "restart to apply". A refused file is logged and the one in force stays; a restart on a broken
  file starts on the panel's own last good copy (kept in the database, apart from the worker's).
- The panel's `*_env` keys (`nvd_api_key_env`, `github_token_env`,
  `sign_in.client_secret_env`) name their own variable, the one their source names (the same NVD
  key or GitHub token) or one outside `RASTREIA_*` and `CVE_WATCH_*`; never `VIGIA_CENTRAL_*`,
  another secret of the worker's sections or a variable a second key names.
- `RASTREIA_CONFIG` is also the default of `-c` (else `config.toml`, as before).
- `config.example.yaml` has every panel key; docker-compose.yml gives the panel the config
  directory and `RASTREIA_CONFIG`, and `rastreia.env.example` keeps only its secrets.

### Changed
- **The variables are `RASTREIA_*`** (`CVE_WATCH_DB` → `RASTREIA_DB`, and so on, same suffix).
  Until 1.0 each one is also read under its old name when the new one is not set, and every
  process logs once, on stderr, the old names it read (never their values). Names a
  configuration chooses (`*_env` values such as `CVEWATCH_MASTODON_TOKEN`, `client_id_env` in
  goweb's providers file) are read exactly as written. Cookies (`__Host-rastreia*`), the API
  token prefix (`cve-watch_`) and the data files (`users.json`, `tokens.json`, `sessions.json`)
  do not change: nobody is signed out and every token keeps working.

### Deprecated
- The `CVE_WATCH_*` names: **1.0 no longer reads them.**
- The panel's settings as variables: 1.0 reads them only from the file (the environment keeps
  `RASTREIA_LISTEN`, `RASTREIA_DATA`, `RASTREIA_DB`, `RASTREIA_CONFIG` and the secrets).
- The TOML format (`config.toml`): still read, with a warning at load; **1.0 removes it**, with
  `rastreia config import`. Convert once with `rastreia config import config.toml > rastreia.yaml`.

### Adopting the file

Upgrade both containers to 0.25.0 first, with the environment as it is: a 0.24 worker refuses a
file with a `panel:` section. Then, in infra-config's `cve-watch/web-setup.sh`:

1. Step 6, `/etc/cve-watch/web.env`: keep only the places and secrets, under the new names:
   `RASTREIA_SECRET`, `RASTREIA_AUTH_KEY`, `RASTREIA_DATA=/data` and
   `RASTREIA_CONFIG=/etc/rastreia/rastreia.yaml`; the NVD key line becomes
   `sed -n 's/^NVD_API_KEY=/RASTREIA_NVD_API_KEY=/p' /etc/cve-watch/checker.env >> /etc/cve-watch/web.env`.
   Drop `CVE_WATCH_AUTH`, `CVE_WATCH_TOTP_LEVEL`, `CVE_WATCH_BASE_URL`,
   `CVE_WATCH_TRUSTED_PROXIES`, `CVE_WATCH_DB` (db.env sets it), `CVE_WATCH_FAMILY`,
   `CVE_WATCH_LANG`, `CVE_WATCH_TZ` and `CVE_WATCH_AUTH_CONFIG`, and the `sed -i` that deletes
   the first two when the vigia sign-in is on. `CVE_WATCH_LOGIN_CLIENT_ID` and
   `CVE_WATCH_LOGIN_CLIENT_SECRET` stay as they are: `auth.yaml` names them (rename them only
   together with its `client_id_env`/`client_secret_env`).
2. Step 6, `docker create cve-watch-web`: add `-v /etc/cve-watch/conf:/etc/rastreia:ro` (the
   directory, as for the worker).
3. `/etc/cve-watch/conf/rastreia.yaml` (wherever it is written): add the panel section, the
   values web.env had:

   ```yaml
   panel:
     base_url: https://$HOST              # the script's HOST
     lang: pt                             # what web.env had for each of these
     family: gcn
     timezone: <web.env's CVE_WATCH_TZ>
     trusted_proxies: ["$NET_SUBNET"]     # the script's NET_SUBNET
     sign_in:
       providers_file: /auth/auth.yaml   # with the vigia sign-in (LOGIN_CLIENT_ID and its secret set)
       # without it, instead:
       # type: local
       # local: {totp_level: "off"}
   ```

4. Steps 6 and 7, `db.env`: `RASTREIA_DB=postgres://...` instead of `CVE_WATCH_DB=`.
5. Step 7, `worker.env`: `RASTREIA_WORKER_KEY` instead of `CVE_WATCH_WORKER_KEY`, in the
   `printf` and, once, in the existing file
   (`sed -i 's/^CVE_WATCH_WORKER_KEY=/RASTREIA_WORKER_KEY=/' /etc/cve-watch/worker.env`).
6. Run steps 6 and 7. The logs then show `config: ... panel sets ...` and no
   "deprecated variables in use" line. The `config.toml` block and the `config import` branch of
   step 7 keep working until 1.0; drop them before upgrading to it.

## 0.24.3 — 2026-12-21

### Changed
- Reporting to vigia plugs in from the `init` of its `report.go` files, as the go-app-template's
  rule 12 says: the sender, `report-all` and the restart rule for `vigia_central` in
  `report.go`, the queue table and what `Record` queues in `internal/store/report.go`, the
  `vigia_central` type and check in `internal/watch/report.go`. The rest of the code only runs
  hooks. Deleting the three files, their tests and the two marked lines leaves an app that
  vets, builds and runs without goweb/report (`TestBuildsWithoutReport`). What is queued and
  sent (findings and rounds), the settings and their errors are unchanged.

## 0.24.2 — 2026-12-21

### Fixed
- **`rastreia user` manages the accounts the panel signs in with.** With the sign-in in
  `CVE_WATCH_AUTH_CONFIG` (0.24.0), the command still built its local accounts from the
  `CVE_WATCH_*` variables: an account added there could land in another accounts file, with
  another TOTP rule, than the one the panel reads, and its API tokens were recorded under the
  wrong provider. It now reads the same sign-in config as the panel; with the file it needs
  neither `CVE_WATCH_BASE_URL` nor `CVE_WATCH_SECRET`, and says so when the file has no local
  provider.
- Forms are capped at 64 KiB before the sign-in's CSRF check reads them (it allowed 1 MiB).

### Changed
- goweb v0.28.0 (its module moved to `open/base/goweb`; no change in behaviour).
- The Python version, which no longer ran anywhere, left the repository (`cve_watch/`, its
  tests, `pyproject.toml` and the systemd units in `contrib/`). Nothing changes for the Go
  checker: same command line, `config.toml` still read, `state.json` still imported once.

## 0.24.1 — 2026-12-21

### Changed
- The repository moved to `open/vigia/rastreia` (the vigia family's group); the Go module path
  follows. No change in behaviour. The old address redirects.
## 0.24.0 — 2026-12-21

### Added
- The panel can take its current sign-in and the vigia sign-in together (`<PREFIX>_AUTH_CONFIG`,
  a YAML file with both providers): goweb 0.27.1 reads Zitadel's project roles from one
  organization only (`roles_org`, goweb decision 0017), so a role held in another organization
  opens nothing.
## 0.23.3 — 2026-12-20

### Security
goweb 0.26.0: notification webhooks no longer follow a redirect to another host; a demoted
local account's API tokens end.
- **Notification channels follow a redirect only on their own host.** A Mattermost, Slack,
  ntfy or other HTTP channel address that answered with a redirect could send the worker to
  an internal address, replaying the message on a 307. A redirect to another host, or from
  https to http, now fails the delivery at once (no retries).
- **Demoting a local account revokes its API tokens**, on `/admin/users` or with
  `rastreia user level`, not only deleting or disabling it. A token also stops working while
  its account is below the level it had when it made the token. Tokens made before this
  version don't record that level: a demotion done before the upgrade leaves them working
  until they expire (`rastreia token revoke <id>`, or make them again).

## 0.23.2 — 2026-12-20

### Security
- **Signing out now ends the session on the server.** Before, sign-out only cleared the
  cookie in your browser, and a copy of it kept working until it expired. The ended sessions
  are kept in `sessions.json` in the data directory (`CVE_WATCH_SESSIONS_FILE` to move it), so
  they stay ended after a restart.
- **A local account's API tokens end with it.** Deleting or disabling an account, on
  `/admin/users` or with `rastreia user ...`, revokes the tokens it made on the API page, and
  a new account under an old name starts with none.
- goweb 0.25.0: `rastreia token add` without `--days` now warns on stderr that the token never
  ends; the token alone still goes to stdout.

## 0.23.1 — 2026-12-20

### Fixed
- **The Debian tracker no longer runs the worker out of memory.** The tracker is about
  100 MB of JSON, and reading it whole took about 247 MiB, close to the worker's 256 MiB limit;
  the worker could die before sending and recording a check's alerts, and again on every
  retry. It is now read as it arrives, keeping only the packages and CVEs of your findings
  (a few MB). The download is still capped (now 256 MiB) and timed out, and if the tracker
  fails, alerts go out and are recorded without the Debian line, as before.
- **Credentials never follow a redirect to another site.** A source that redirected to
  another host (or from https to http) would have received the NVD API key there. Such a
  redirect is now refused, with an error naming both hosts; no source we read does this.
  Redirects on the same host (GitHub's renamed repositories) still work. The credential test
  on Settings follows the same rule.
- **GitHub repositories named `.` or `..` are refused.** `../orgs` was accepted as
  owner/repo on the panel and through the API, and a check sent the GitHub token to another
  API path with it. The panel and the API now refuse it, a check stops on one from the config
  file, and each part is escaped in the request.

## 0.23.0 — 2026-12-20

### Added
- **The round to vigia after every check** (goweb 0.24.0, kind `round`): when it ran, the
  schedule, whether it went well, the error count (never the text), the sources asked and the
  counts, queued in the same transaction that records the check. vigia now shows rastreia's
  schedule and notices when the checks stop; before, rastreia only sent news, so a stopped
  worker looked active. A check that fails before recording sends nothing.
- **API: `GET /api/v1/runs?limit=`**, the latest checks from the run log, newest first (at most
  200), with the schedule (`every_hours`, `minute`); errors as a count, the text stays on the
  panel.

## 0.22.1 — 2026-12-20

### Changed
- The API page's look: the routes legend in its own card (it now explains "public" too),
  scopes and errors in color, and the examples colored like an editor. Copy still copies the
  plain text.

## 0.22.0 — 2026-12-20

### Added
- **API in the menu.** The page documents every route (how to call, the scope each needs,
  scopes and errors, examples you copy, parameters), the same page as the other apps of the
  family, for everyone. Signed in, you make your own read token there (1, 7 or 30 days, shown
  once), see when each was last used and revoke it. Write scopes stay on the command line.

## 0.21.0 — 2026-12-19

### Added
- Optional sending of the findings to a central platform such as vigia.one: a `vigia_central`
  table (`url`, `token_env`) in the config file. Every critical finding is queued in the
  database when it is stored and the worker sends the queue, with retries, so nothing is lost
  while the platform is away. Alerts are not affected: they go out once, as before, and a
  missing token or a finding the platform could not take never stops a check.
- `rastreia report-all -c rastreia.yaml` queues every stored finding for the platform (the
  first time an installation reports).

### Changed
- A `*_env` setting that is not a variable name is refused without repeating its value.

## 0.20.3 — 2026-12-18

### Security
- The product "Test" button runs at most 3 searches at a time, one test at a time per process
  (a second one is told to try again in a moment), and every request, retry and wait stops
  when the test does: repeated clicks can no longer pile up requests against NVD. A product
  with many CPEs and keywords now shows more of them as too slow within the 25 s budget.
- At most 100 products made on the panel or through the API (the config file's do not
  count); past that the panel says so and the API answers 422 `products_full`.
- Failure notices, "source unavailable" notices and the daily summary neutralise what people
  typed, as alerts do: "@" never mentions anyone, and on Mattermost a product name never
  becomes a link or formatting (the panel's link stays clickable).
- A feed's advisory IDs, fixed versions and severity reach the alerts only in their expected
  shape, so a feed entry cannot add a line, a link or a mention, and an odd ID no longer
  stops a Mastodon batch.
- The delivery log and a channel test's result keep "HTTP 404 from https://host" or a short
  reason (timed out, connection refused, the SMTP server answered 550); the full error, with
  addresses and replies, goes only to the worker's log.

## 0.20.2 — 2026-12-18

### Security
- A product's include, exclude and KEV patterns may compile to at most 300 steps
  (`watch.MaxPatternInsts`), from the panel, the API or the file: a pattern like `\pL{1000}x`
  is linear but costs about 0.8 s per long advisory text, and twenty of them could stretch a
  round to hours. The patterns in use need 17 to a few dozen.
- A feed's links reach the alerts only as plain https URLs (no space, markup or "@").

## 0.20.1 — 2026-12-18

### Changed
- The look is open/gcn/ui 0.3.0 (the Ubuntu font, served by the app; the period tabs).
- The CSP allows the app's own fonts (`font-src 'self'`), checked by a test.

## 0.20.0 — 2026-12-17

### Added
- **Write API** (decision 0011), for the CLI, the MCP server and Terraform: `POST /products`,
  `PUT /products/{name}`, `DELETE /products/{name}` (scope `products:write`) and
  `POST /checks` (scope `checks:write`). Bearer tokens only, never a browser session. Products
  from the config file answer 409 `managed_by_file`; bodies follow the panel's rules (422 with
  the fields that failed).
- `GET /products/{name}` and `GET /config` (the config file as the worker last saw it).
- The settings page shows the config file: its name, products and when it was read, or that it
  was refused (the reason, for administrators).
- **Partial fix** signal: when the vendor or one Debian release already has a fix and another
  line does not (bookworm still "not yet", say), the panel says "partial fix" instead of "no
  fix", with its own legend entry; the API adds `partial_fix`. The "no fix only" filter still
  shows both.

### Changed
- `GET /products` returns every field of a product (note, kev, include, exclude, who and when).
- The worker writes the config file's products to the database at start and on each reload, so
  their names are locked before the next check.
- A product's list items must not be empty or start or end with spaces (the form already
  trimmed them).

## 0.19.0 — 2026-12-17

### Added
- **YAML configuration** (decision 0010): `rastreia.yaml`, with the same settings as
  config.toml. The format follows the file name; `config.toml` is still read.
- `rastreia config import config.toml > rastreia.yaml` converts a TOML file, and
  `rastreia config check <file>` validates one as the worker would.
- The worker reads the configuration file again when it changes, between jobs, with no restart.
  A file that does not load is refused, logged once, and the one in force stays. With
  `CVE_WATCH_DB` set, the last accepted file is kept in the database and a restart on a broken
  file starts on it (new table `confkit_last_good`).

### Changed
- A `*_env` setting whose value is not a variable name is refused when the file loads (it may be
  a pasted secret), and the error does not repeat the value.
- The products form shows the product as a `rastreia.yaml` list item; the panel says "the config
  file" instead of config.toml.

## 0.18.0 — 2026-12-17

### Added
- **PostgreSQL** (decision 0009): `CVE_WATCH_DB` takes a `postgres://` DSN; the checker, the
  worker and the panel use it. Real types on PostgreSQL (booleans, timestamps), versioned
  migrations. SQLite still works (tests, development).
- `rastreia db import <file.db>`: copies a SQLite database (findings, runs, products, the
  schedule and queue, credentials, channels, deliveries) into a fresh PostgreSQL database named by
  `CVE_WATCH_DB`, in one transaction, and prints the rows on both sides.

### Changed
- `CVE_WATCH_DB` now wins over `database` in config.toml (a DSN carries a password). With
  PostgreSQL, `CVE_WATCH_DATA` must be set (local accounts, API tokens).
- open/gcn/goweb v0.9.0 → v0.11.0.

## 0.17.0 — 2026-12-16

### Changed
- **cve-watch is now rastreia**, at rastreia.gutocarvalho.net (cve.gutocarvalho.net redirects
  there): the repository (open/gcn/rastreia), the Go module, the command (`rastreia`), the image
  (`images/rastreia`), the name on the pages, the default Mattermost user name and e-mail subject
  prefix, and the API's User-Agent. The settings keep the `CVE_WATCH_` prefix; the default
  database file (`cve-watch.db`), the API tokens (`cve-watch_...`) and the keys that keep alerts
  from repeating are unchanged. Sign in again after the move: the session cookie has the new name.

## 0.16.0 — 2026-12-15

### Added
- **OpenAPI contract**: `openapi.yaml` (OpenAPI 3.1) documents the API and is served, public,
  at `GET /api/v1/openapi.json`. `TestAPIContract` fails when a route and the document differ.
- **Slack and ntfy channels** (open/gcn/goweb 0.8.0 → 0.9.0): alerts go to a Slack incoming
  webhook (text escaped so a source cannot add links or mentions) and to an ntfy topic (one
  notification per run, urgent).

### Changed
- The API uses the family's common style (goweb's `api` package, shared with atualiza and
  updates). Errors now also carry a short `message`; `GET /api/v1/health` adds the common
  fields (`app`, `status` ok/degraded/down, `checks`) and keeps the old ones; any unknown path
  under `/api/` (not only `/api/v1/`) answers a JSON 404 behind the token.

## 0.15.2 — 2026-12-15

### Added
- `CVE_WATCH_TOTP_LEVEL=off`: local accounts sign in without TOTP, administrators included; each
  person can still turn it on in "Your account" (open/gcn/goweb 0.7.1 → 0.8.0). The default stays
  TOTP for administrators.

## 0.15.1 — 2026-12-01

### Fixed
- The panel answered 500 after signing in (`disk I/O error (6410)`) once sorting the CVEs not
  analysed yet needed a temporary file: the read-only container had nowhere to put it. SQLite now
  keeps temporary data in memory (open/gcn/goweb 0.7.0 → 0.7.1).

### Changed
- `docker-compose.yml`: both services get a small `/tmp` (tmpfs).

## 0.15.0 — 2026-11-19

### Added
- A read-only API, `/api/v1`: `findings`, `pending`, `products`, `health` and `cve/{id}`, as
  JSON, with the panel's filters and `limit`/`offset`. It needs a token (`Authorization: Bearer`)
  or a signed-in browser session. Tokens: `cve-watch token add <name> [--days N] [--by WHO]`,
  `token list`, `token revoke <id>`, run in the panel's container; viewer level, never a page,
  only a hash stored (open/gcn/goweb 0.7.0). README "API (read only)", ADR 0008.

### Changed
- CVEs not analysed yet, after an independent review: read after the alerts are sent (a slow or
  large read never holds them), page by page (never the whole window in memory), and never more
  than 7 days back (after a long stop it skips ahead and logs it; the alert searches cover the
  gap). A CVE NVD rejects leaves the list. The panel's groups and the counts come from one SQL
  query instead of reading up to 5,000 rows. The summary names at most 15 products (the rest in
  one "- +N: count" line), with names defanged.
- The daily summary differs from the Python version's (pending counts, also on days with alerts).
  The Python checker no longer runs anywhere and has no pending list: it is left as it is until
  it is removed.
- open/gcn/goweb 0.5.1 → 0.7.0 (several sign-in providers from a YAML file are now possible;
  nothing changes for the current `CVE_WATCH_AUTH=local`).

## 0.14.3 — 2026-11-19

### Changed
- Panel: the "Not analysed by NVD yet" block is a list of products, one per line (count,
  "N scored 9+", top score), each opening and closing on click to its 10 highest and "see
  all". No script: native `<details>`, with a CSS animation where the browser supports it
  (none with reduced motion). With the product filter on, that product comes open.

## 0.14.2 — 2026-11-19

### Changed
- The daily summary lists, per product, how many CVEs NVD has not analysed yet were first
  listed the day before ("- nginx: 16"), most first, then one link to the panel: counts only,
  the panel lists the CVEs. `pending` takes `{date}`, `{list}` and `{url}`.

## 0.14.1 — 2026-11-19

### Changed
- The daily summary says only how many CVEs NVD has not analysed yet were first listed the
  day before, with one link to them on the panel, instead of one line per product: the panel
  lists them. `[daily_summary]` keeps `pending` (now `{date}`, `{count}`, `{url}`) and
  `panel_url`; `pending_more` is gone.

## 0.14.0 — 2026-11-19

### Changed
- Panel: the "Not analysed by NVD yet" block is grouped by product, the product with the
  highest score first. Each group shows its 10 highest, a "N scored 9+" mark and "see all",
  which opens the product filter: all of its CVEs, 25 a page. A CVE naming two products is in
  both groups, tagged with the other.
- Matching a CVE that NVD has not analysed: a name or keyword of up to 3 characters matches
  as written ("Go", "PHP", "APT", so "go" in a sentence does not), and never inside a file
  name ("edit.php" is not PHP).

### Added
- Products take `cna`: who publishes their CVEs, as NVD's sourceIdentifier (an e-mail
  address or a UUID). A CVE not analysed yet from one of them counts for the product even
  when its description does not name it: Go's never say "Go" ("net/http", "cgo"). On the
  web form under the advanced options; the Python version accepts the key and ignores it.

## 0.13.0 — 2026-11-19

### Added
- The daily summary names, one line per product, the CVEs NVD has not analysed yet that were
  first listed the day before ("On 18/11 we found 6 CVEs about nginx that NVD has not analysed
  yet. Check on the panel whether they matter"), most first, at most 8 products plus one line
  for the rest, each linked to the panel filtered by the product. It comes even on a day with
  alerts, which do not cover these. New `[daily_summary]` keys: `pending`, `pending_more` and
  `panel_url` (empty = no link).

## 0.12.0 — 2026-11-19

### Added
- Panel: a "Not analysed by NVD yet" block at the end, with every CVE that names a watched
  product and that NVD has not analysed (Received, Awaiting or Undergoing Analysis, so no CPE),
  whatever its score, highest publisher score first, 25 a page, each linked to NVD. It follows
  the product filter and the search. These send no alert. Until NVD analyses them the alert
  searches cannot see them: on 18/11/2026 F5 published nginx HTTP/2 and HTTP/3 CVEs rated 9.2
  (CVSS v4) that no search returned.
- The checker reads them once per run (every CVE NVD changed since the last read, no product
  filter; the first read goes back 7 days) and matches the product's name, or each part of a name
  like "QEMU / KVM", and its keywords as whole words in the description, with its include and
  exclude rules. A CVE leaves the block when NVD analyses it below 9, when an alert covers it, or
  after 120 days. Analysed at 9 or more, it stays. A failed read only logs and is retried next
  run: it never fails the check nor holds the alert window. `--dry-run` lists them on stderr; its
  stdout is unchanged (same as the Python version, which has no panel and does not read them).

## 0.11.0 — 2026-11-14

### Changed
- A source that is down for now (a timeout, a network error, HTTP 429 or 5xx after every retry)
  no longer fails the check: the run ends well, the Uptime Kuma heartbeat stays up (its message
  names the source), and the same window is searched again next time, so nothing is missed.
  The outage still counts in the panel's source health. A mistake of ours (a bad token, a 404)
  fails the check as before.
- The worker sends a "source unavailable" notice when that happens, so someone looks at the
  source: to the channels that get failure notices or, with no channel on the panel, through
  config.toml's notifiers. The Python checker classifies outages the same way.

## 0.10.3 — 2026-11-11

### Changed
- Notifications: Microsoft Teams shows among the coming channel kinds (open/gcn/goweb 0.5.1).

## 0.10.2 — 2026-11-11

### Changed
- Header as in VISUAL.md: everything on the right as pills, the account and accounts too (they
  were underlined links); the kicker says gutocarvalho.net.
- Product origin tags use the tokens instead of fixed colours.

## 0.10.1 — 2026-11-11

### Changed
- Products: where each one comes from reads at a glance, in filled tags of their own colour
  (file grey, web violet, as in atualiza), apart from the outlined state tags.

## 0.10.0 — 2026-11-11

### Changed
- The schedule, job queue, sealed secrets, credentials and notification transports now come from
  open/gcn/goweb 0.5 (`jobs`, `seal`, `creds`, `notify`, `sqlitekit`), shared with atualiza
  (decision 0007). Nothing changes for whoever uses it: same pages, same database, same
  messages (the requests sent are pinned by a golden test).

### Security
- A Mattermost webhook URL must be https, checked when saved and again when sent.
- A stored schedule that does not validate leaves the worker on the default instead of stalling.

## 0.9.2 — 2026-11-11

### Added
- Two-step sign-in setup shows a QR code to scan, beside the key (open/gcn/goweb 0.4.0).

## 0.9.1 — 2026-11-11

### Security
- Secrets are sealed bound to what they are for: a channel's kind, field and destination (the
  Mastodon instance, the SMTP host, port and user), a credential's service. A stored secret can no
  longer be sent elsewhere by changing the destination: the panel asks for it again, and a sealed
  secret moved to another destination (even straight in the database) does not open in the worker.
  Credentials saved with 0.8.0 must be saved again.

## 0.9.0 — 2026-11-11

### Added
- Settings → Notifications: channels (Mastodon, Mattermost, e-mail) made and changed on the panel,
  each choosing what it receives (critical alerts, daily summary, check failures), with "send test",
  on/off, delete (when off) and the latest deliveries. Secrets are sealed for the worker and never
  shown back; an empty secret field on edit keeps the stored one.
- Kinds are declared as data: the form and its checks come from each kind's fields, so adding one
  (Slack, Telegram, ntfy, webhook are listed as coming) needs no page changes.
- "Import from config.toml": the worker turns the file's notifiers into channels, sealing the
  secrets from its environment.
- A notice to the channels that ask for it when a check fails.

### Changed
- While no channel exists on the panel, config.toml's notifiers are used as before. Once one does,
  only the panel's channels count; if none of them takes alerts, alerts are held instead of being
  marked as sent.

## 0.8.0 — 2026-11-11

### Added
- Settings → Credentials: the NVD API key and the GitHub token are saved on the panel, sealed with
  the worker's key so only the worker can read them (the panel cannot, and no page shows them).
  They win over the worker's environment; deleting one falls back to it. Each can be tested: the
  worker checks it with the service, and a GitHub token with any scope is refused.
- `CVE_WATCH_WORKER_KEY` (64 hex characters) for the worker; without it credentials cannot be
  saved on the panel and the environment's are used.

## 0.7.1 — 2026-11-11

### Fixed
- A worker started for the first time after the summary hour could mark the due check as
  skipped instead of today's summary.
- A job's lease is 3 h, so a slow run is never started again while still running.

## 0.7.0 — 2026-11-11

### Added
- `cve-watch worker`: runs the checks on a schedule kept in the database, with a job queue in the
  same SQLite file, instead of cron. A slot runs once even across restarts; a worker that dies
  mid-run has its job retried (up to 3 times).
- Settings → Schedule: how often to check (1, 3, 6, 12 or 24 h) and at which minute, the daily
  summary on/off, its hour and time zone, holding alerts for maintenance (2 h or until 08:00), and
  "check now". Administrators change it, editors may check now, everyone sees the latest runs, the
  schedule's change log and whether the worker is alive.
- The panel shows times in the schedule's time zone.

### Changed
- The daily summary uses the schedule's time zone (the `[daily_summary]` one until a schedule is saved).

## 0.6.0 — 2026-11-11

### Added
- CPE search: a "use" button on each result adds that CPE to the product's list (no copying),
  results already in the list show as added, and an empty search box searches by the product's
  name. The product whose name matches the search comes first.

## 0.5.0 — 2026-11-11

### Added
- Every product opens filled in from the list. Products from `config.toml` (and every product, for
  someone who can only view) show read-only, as an example of how a product is set up.
- "Use as template": a new product starts from another one's settings, without its name.

## 0.4.0 — 2026-11-10

### Added
- Products on the web: editors and administrators add, change, pause and delete products on
  `/products` without touching `config.toml`. The form checks every field (CPE format, GitHub
  `owner/repo`, Debian package names, regexes that compile), finds CPEs in the NVD dictionary,
  and has a **Test** button that runs NVD, KEV and GitHub for the last 119 days without storing or
  sending anything. Products from `config.toml` are listed as "file" and stay read-only there.
- A new web product's first run records what already exists without alerting, so adding one sends
  no burst of old CVEs; it alerts like the rest afterwards. A name in `config.toml` always wins.
- `CVE_WATCH_NVD_API_KEY` and `CVE_WATCH_GITHUB_TOKEN` (optional) for the panel's tests.

### Changed
- The panel opens the database read-write (for products only); it also creates it when the
  checker has not run yet, instead of restarting.

## 0.3.0 — 2026-11-10

### Changed
- Rewritten in Go: one static binary (`registry.gutocarvalho.net/images/cve-watch`) with the same
  command line (`-c`, `--dry-run`, `--since`, `--init`, `--test-notifiers`, `--daily-summary`),
  the same `config.toml`, sources, alerts and rules. Unknown keys and bad regexes in the config now
  fail at start, naming the product.
- State moves from `state.json` to a SQLite file (`database`, default `cve-watch.db`). The first
  run imports `state.json` once, so nothing already sent is sent again.

### Added
- Every critical finding is kept with its details (summary, dates, fix, Debian status, sources),
  including those recorded with `--init` and those whose alert could not be sent.
- `cve-watch serve`: a read-only panel of the findings by period (today, 7 and 30 days, 6 months,
  1 year), product, KEV and fix status, with the health of each source, in Portuguese and English.
- Sign-in for the panel from open/gcn/goweb: Mastodon roles, any OpenID Connect provider or local
  accounts (`cve-watch user ...`, TOTP for administrators, `/admin/users`).

## v0.2.1 — 2026-10-28

### Fixed
- Mastodon: the link (and part of the fix line) could be cut off by `max_chars`. The summary now shrinks
  instead, so the date, fix and link lines always fit.

### Added
- Mastodon `markdown = true`: sends the alert as `text/markdown` with timeline, status and ref sections
  (for servers that render markdown, such as glitch-soc; vanilla Mastodon would show it raw).

### Changed
- Alerts say why they fire now: first seen, old CVE just added to CISA KEV, old CVE updated to critical,
  or an update to one already sent (now in KEV, now critical).
- The date line shows the last upstream update (NVD `lastModified`, advisory `updated_at`) when it differs
  from the publication date.

## v0.2.0 — 2026-10-27

### Added
- `--daily-summary`: once a day, report on the previous day. When no critical alert was sent it says so,
  or warns that a check failed or that none ran, so silence is never ambiguous. Configured in
  `[daily_summary]` (time zone, date format, message texts).
- Normal runs keep a 14-day run log (`runs`) in the state file, which the summary reads.
- Notifiers gained `send_text()` for plain messages.

## v0.1.0 — 2026-10-16

First public release.

### Added
- Sources: NVD API 2.0 (by CPE and keyword), CISA KEV, GitHub repository security advisories.
- Critical filter: CVSS ≥ 9.0, vendor severity CRITICAL, or listed in CISA KEV.
- Products fully defined in `config.toml`: CPEs, keywords, GitHub repos, KEV regexes, include/exclude regexes.
- Fix information on every alert: upstream fixed versions (GitHub advisories, NVD) and optional Debian
  security tracker status per release.
- Publication date and KEV date on every alert, with a "N days ago" counter. KEV-only findings get their CVSS
  score and publication date from NVD.
- Pluggable notifiers: Mastodon (direct message by default), Mattermost incoming webhook, e-mail (SMTP).
- Deduplication through a JSON state file; a finding is sent again only if it enters KEV or becomes critical.
- `--dry-run`, `--since`, `--init`, `--test-notifiers`, `--version`.
- Optional heartbeat to an Uptime Kuma push URL (`up`, or `down` with the reason when a source or a
  notifier fails).
- Retries for transient NVD errors (404/503 under load).
- Third-party text is defanged: @mentions neutralised everywhere, Markdown escaped for Mattermost;
  secret-bearing URLs (webhooks, push) never appear in errors or heartbeat messages.
- systemd service and timer in `contrib/`.
