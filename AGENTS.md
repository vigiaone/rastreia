# AGENTS.md — rastreia

One Go binary with two jobs. The **checker** (`rastreia -c rastreia.yaml`, run by the worker) reads NVD,
CISA KEV, GitHub security advisories and, optionally, the Debian security tracker, keeps only
critical findings (CVSS 9+ or in KEV; lower for a product with `min_score`, decision 0017) for the products in the config file (`rastreia.yaml`, YAML only since 1.0; decisions 0010, 0015), sends each one once to
Mastodon, Mattermost, Slack, ntfy and/or e-mail, and stores everything in PostgreSQL (SQLite for
tests and development; decision 0009). The **panel**
(`rastreia serve`) shows what is stored, read-only; its settings are the `panel:` section of the
same `rastreia.yaml` (`RASTREIA_CONFIG`, else `rastreia.yaml`; decisions 0014, 0015), and only
there: the environment holds places and secrets. The [README](README.md) documents
configuration, secrets and scheduling. It follows open/base/go-app-template.

The Python version (cve-watch until 0.2) no longer runs anywhere and left the repository in
0.24.2; the checker keeps its command line and the one-time `state.json` import (its
`config.toml` is `rastreia.yaml` since 1.0).

Before a merge request, run `scripts/pre-pr.sh` (the pipeline's gates, locally, in Docker) and follow
[CONTRIBUTING.md](CONTRIBUTING.md).

## Commands

```sh
gofmt -l .                  # must print nothing
go vet ./...
go test -p 1 ./...          # what CI runs
CGO_ENABLED=1 go test -p 1 -race -shuffle=on ./...   # what CI's go:race job runs (ci-templates go-test.yml)
# then the same on PostgreSQL (CI does both); locally, a throwaway server:
#   docker run -d --rm --name pg-rst -e POSTGRES_HOST_AUTH_METHOD=trust -p 127.0.0.1:55461:5432 postgres:17-alpine
GOWEB_TEST_POSTGRES='postgres://postgres@127.0.0.1:55461/postgres?sslmode=disable' GOWEB_TEST_BACKEND=postgres go test -p 1 ./...
go install golang.org/x/vuln/cmd/govulncheck@v1.11.0 && "$(go env GOPATH)/bin/govulncheck" ./...
scripts/pre-pr.sh           # every CI gate, locally (Docker only); --quick while iterating
go run . -c rastreia.yaml --dry-run --since 30d    # real sources, sends nothing, writes nothing
go run . config check config.example.yaml          # validate a config file, panel section included
# the panel on :8080 with a local account: rastreia.yaml from config.example.yaml (base_url
# http://127.0.0.1:8080, no TOTP), the two secrets in the environment (panel.env.example)
RASTREIA_CONFIG=rastreia.yaml RASTREIA_SECRET=... RASTREIA_AUTH_KEY=... go run . user add ana viewer
RASTREIA_CONFIG=rastreia.yaml RASTREIA_SECRET=... RASTREIA_AUTH_KEY=... go run . serve
docker build --build-arg BUILD=local -t rastreia:local .
```

## Map

| Path | What it holds |
|---|---|
| `main.go` | command line (checker flags, `serve`, `-healthcheck`, the start refusal), the panel's settings and their checks (`loadConfigFrom`, each under its old variable's name), the HTTP server; the optional parts' hooks (`commands`, `checkerStores`, `workerStarts`, `configReloads`, `checkStarts`) |
| `config_file.go`, `config.example.yaml` | the panel's `panel:` section of `rastreia.yaml` (decision 0014): `fileKeys` (key ↔ variable, secret, live, shared source key), the parse on top of the worker's, the file over the environment (`over`: settings only from the file), `retiredEnv` (the variables 1.0 refuses at start), `*_env` refusals, reload, the panel's last good copy (meta `panel_config_last_good`), the commands' view (`commandGetenv`) |
| `internal/watch/env.go` | the old `CVE_WATCH_*` names rastreia read up to 0.25 (`AppVars`, `OldName`, `OldNames`), for the start refusal and the `*_env` check |
| `settings.go` | Settings → Schedule: the schedule form (admins), "check now" (editors), worker state, latest jobs |
| `notifications.go` | Settings → Notifications: channels list, form built from the kind's fields, test/on/off/delete, import, deliveries |
| `channels_worker.go` | the worker's side: which channels get what, delivery log, test and import jobs, failure notices |
| `credentials.go` | Settings → Credentials: seal and store (admins), test, delete; the state only, never a value |
| `worker.go` | `rastreia worker`: goweb's `jobs.Runner` with rastreia's jobs (check, summary, tests, import) |
| `report.go`, `internal/store/report.go`, `internal/watch/report.go` | sending to a central platform (decision 0012), each plugged in from its file's `init` (rule 19): the worker's goweb `report.Reporter`, `report-all`, keeping `vigia_central` until a restart (`report.go`); the queue table and what `Record` queues in its transaction, each critical finding and the round (`internal/store/report.go`, through `recordHooks`); the `vigia_central` type and check (`internal/watch/report.go`, through `configChecks`). Never through notify (`TestReportingNeverAlerts`); only the worker sends |
| `api.go` | the API's reads `/api/v1` (findings, pending, products, health, cve, config) on goweb's `api.Router` behind `RequireToken`; `rastreia token ...` is in `main.go` |
| `metrics_test.go` | `/metrics` (goweb `metrics`, its decision 0018): only on the `panel.metrics.listen` listener, never on the app's port; labels are route patterns and check names, never a path. `newMetrics` and `health` are beside the health route; `logkit.Init` in the server and worker modes makes the log JSON |
| `apidocs_test.go` | `/api-docs`, the menu's API page: goweb `apidocs` (`handleAPIDocs` in `server.go`), people's own read tokens (goweb 0014) |
| `api_write.go` | the API's writes (decision 0011): products (POST, PUT, DELETE; `products:write`) and "check now" (`checks:write`) behind goweb's `RequireScope`; 409 `managed_by_file` for the file's products |
| `openapi.yaml` | the API's contract (OpenAPI 3.1), embedded and served at `/api/v1/openapi.json`; `TestAPIContract` holds it against the routes: change both together |
| `products.go` | the products pages: list, form (validation, CPE search, Test), pause/delete of web products |
| `server.go` | routes, sign-in (goweb: provider from `panel.sign_in`, events to the log), security headers, panic recovery, the panel and products pages, filters in the query string |
| `i18n.go` | every page text in pt and en |
| `version.go` | version `X.Y.Z-BUILD` from `VERSION` + CI build number; releases from `CHANGELOG.md` |
| `internal/watch/` | the checker: `config.go` (the config file, YAML only, checked at load; a `.toml` name is refused with how to convert it), `panel.go` (the `panel:` section's shape, `EnvNames`), `model.go` (`Product`, `Finding`), `sources.go` (NVD, KEV, GHSA; `FetchPending`: CVEs NVD has not analysed yet, panel only), `enrich.go` (NVD details, Debian), `notify.go` (the text of alerts and summaries per channel kind; sending is goweb/notify's), `format.go` (alert text), `run.go` (`Check`, `Why`, heartbeat), `summary.go` (daily summary), `http.go` (the one HTTP helper) |
| `internal/store/` | PostgreSQL or SQLite (goweb's pgkit/sqlitekit, with goweb's jobs, creds and notify tables embedded): both schemas (`rastreia-1` on PostgreSQL), `rdb` (rebinds `?`), `Record` (one transaction per run), the Python `state.json` import, `ImportSQLite` (`rastreia db import`), the `pending` table (CVEs not analysed yet), the panel's queries, web products (`products.go`); `storetest/` picks the test database |
| `internal/relnotes/` | copy of open/gcn/relnotes (update with its `sync.sh`, never by hand) |
| `templates/`, `assets/` | pages; `assets/style.css` is a copy from open/base/ui (never edited here), `assets/rastreia.css` is ours |
| `config.example.yaml` | example products, sources, notifiers and every panel key (`TestConfigFile`, `TestExampleYAML`) |
| `docs/decisions/` | decisions that are expensive to change (0002: Go, SQLite, dependencies; 0003: products on the web; 0004: worker and queue; 0005: sealed secrets; 0006: notification channels; 0007: worker code in goweb; 0008: read-only API; 0009: PostgreSQL; 0010: YAML config, reloaded; 0011: write API; 0012: report to central; 0013: migration order (the rest superseded); 0014: panel in rastreia.yaml; 0015: 1.0, settings only in the file, no CVE_WATCH_* names, no TOML) |
| `docker-compose.yml`, `.env.example`, `panel.env.example`, `worker.env.example`, `auth.example.yaml`, `contrib/initdb/` | the install (README > Install), named as go-app-template's decision 0004 says: PostgreSQL with its first-boot role and database, the panel (`rastreia`), the worker (`rastreia-worker`), `./config` mounted at `/config`; `.env` is compose's, `panel.env` the panel's secrets (its settings are in `config/rastreia.yaml`, its providers file in `config/auth.yaml`), `worker.env` the worker's (secrets the panel never gets). Tested from a clean copy: change them together with the README |
| `deploy/k8s.yaml` | the example for Kubernetes, to copy into the repository that deploys; change it with the README |

The schedule, job queue, sealed secrets, credentials store and notification transports are
open/base/goweb packages (`jobs`, `seal`, `creds`, `notify`, `sqlitekit`), shared with atualiza.
Fix or extend them there, release goweb, then `go get` it here; never copy them back. What
messages say (`format.go`, `notify.go`) stays here. `testdata/notifier-requests.golden` pins
the requests the notifiers send: it must not change unless the message is meant to.

## Rules a change must keep

1. **No secrets in config.** Settings that need one end in `_env` and hold the name of an
   environment variable; never read a secret value from the config file, never print one (errors
   show `Where(url)`, scheme and host only, and never repeat a value from an `_env` setting).
2. **Each finding is sent once**, and again only when it gets worse (enters KEV or becomes
   critical). If every notifier fails, findings are stored but not marked as sent, so the next run
   retries; one failing notifier does not block the others.
   `Finding.Critical` is what "critical" means; `Finding.Alerts` is what is sent (a product's
   `min_score`). A new or changed alert rule starts silent (`firstOfRule`, `TestAlertRule`).
3. **`--dry-run` sends nothing and writes nothing** (the database is opened read-only, or in
   memory before the first real run).
4. **Adding a product is configuration, not code.** Unknown keys and bad regexes fail at load,
   naming the product. A new source is registered in `sources`; a new notifier kind, see rule 10.
5. **Lengths are characters, not bytes** (`runeLen`): Mastodon counts characters, and the alert
   must always keep its date, fix and link lines.
6. **Third-party text is data.** Alerts defang `@` and escape markdown; pages escape everything
   (html/template) and link only http(s) URLs.
7. **Security headers on every response**, strict CSP with no `unsafe-inline`; pages have no
   inline script, style or handler, and the panel has no script at all.
8. **No internal detail on a page**: errors are logged, the visitor gets the translated status.
9. **Scheduling lives in the database, never in cron.** The worker queues and runs jobs; the
   panel only writes the schedule and queues "check now", and never runs sources or notifiers
   itself (it does not hold their secrets). Job keys keep a slot from running twice (ADR 0004).
10. **Notification kinds are declared** in open/base/goweb `notify` (ADR 0006, 0007): a new kind is a
    `Kind` + transport there, then here a case in `Channel.Send` (`internal/watch/notify.go`) and a
    sample in `kindSamples`; `TestKindsContract` must pass for it. Never a page
    per kind. While no channel exists, the config file's notifiers are used.
11. **Secrets are sealed for the worker** (ADR 0005). The panel stores only sealed text and never
    shows a secret back; secrets never go in job payloads, results, logs or pages
    (`TestCredentialsEndToEnd`). The worker's private key stays outside the shared data volume.
12. **Products have two origins.** The config file's ones are rewritten by each run and read-only on
   the web; web ones are stored with who and when, merged into each run, and a name in the file
   always wins. A new web product's first run is silent (`Product.Silent`). The worker writes the
   file's products at start and on each reload (`SyncFileProducts`), so their names are locked
   at once. Panel writes need `auth.Editor` and `a.CSRF`; API writes, a token scope. Both go
   through `checkProduct`: one set of rules.
13. **Every page needs sign-in** (open/base/goweb, `a.Require(auth.Viewer, ...)`), except `/healthz`, `/livez`, `/readyz`,
   `/assets/`, `/robots.txt` and the release notes (`TestPagesNeedSignIn`). Every `/api/` route
   needs a token or a session (`RequireToken`, `TestAPINeedsToken`) and answers JSON; a route that
   writes needs a token with its scope, never a session (`RequireScope`, `TestAPIWritesNeedScope`),
   and refuses what the config file sets with 409 `managed_by_file`. Never write sign-in code
   here: fix or extend goweb and `go get` it. Forms that change something need `a.CSRF`.
14. **Tests stay offline** (fake upstreams with httptest); a behaviour change comes with a test.
    Both languages for every page text (`TestTextsInBothLanguages`).
15. **Container**: static binary, distroless nonroot (65532), read-only root, no capabilities.
16. Code, comments, commits, README in English; pages in pt and en.
17. **Both databases** (0009): SQL written once with `?`; what one database lacks is bridged in the
    schema or behind `IsPostgres`, with a test that runs on both (`storetest.Target`). Upserts
    name the target table's columns. A released PostgreSQL migration is never edited.
18. **Config is YAML first** (the go-app-template's rule 2; 0010, 0014, 0015). One `rastreia.yaml`
    for the worker and, in its `panel:` section, the panel; YAML only (a `.toml` name is refused
    with how to convert it, `TestTOMLRefused`). The file is reloaded, never trusted blindly: the
    worker takes a changed file between jobs only if it loads, the panel every 30 s only if it
    passes the worker's checks and its own with the environment; a refused file keeps the one in
    force, across restarts (each its own last good copy: `TestReload`). **Settings come only from
    the file**: each panel key goes through `loadConfigFrom` under its old variable's name, and
    `fileSettings.over` answers a setting from the file or not at all, never from the
    environment (`TestSettingsOnlyFromFile`). The environment holds only places and secrets
    (`RASTREIA_LISTEN`, `_DATA`, `_DB`, `_AUTH_DB`, `_CONFIG`, `_SECRET`, `_AUTH_KEY`, `_WORKER_KEY`) and
    the variables the `*_env` keys name. A setting's variable or an old `CVE_WATCH_*` name set
    at start stops the process, naming each with what to use, never a value (`retiredEnv`,
    `TestRetiredEnv`); a worker setting that was a variable is listed in `retiredWorker` by the
    part that reads it (1.1: `RASTREIA_INSTANCE_NAME` → `vigia_central.instance_name`, from
    `report.go`); names a configuration chose are never refused. Only
    `lang` is live; the rest logs "restart to apply". Secrets only as `*_env` names, refused when
    they point at another rastreia variable, an old name, the central's token or another key's
    secret (`TestEnvAliasRefused`); errors name the key, never the value. A new panel setting: a
    `fileKeys` entry, a `watch.Panel` field, `config.example.yaml` (`TestConfigFile`), README >
    Settings; a name the panel reads that is neither a key nor a place or secret fails
    `TestOnlySettingsAndPlacesAsked`. **Identities never follow a rename**: the token prefix
    `cve-watch_`, the cookies, `users.json`/`tokens.json`/`sessions.json`, the provider ids,
    the TOTP sealing key and goweb's prefix `RASTREIA` (`TestProductionIdentity`, keep it as it
    is), `cve-watch.db` (`TestDefaultDatabaseName`), the tables and `rastreia-1`
    (`TestStoreNames`), the notify keys (the golden file).
19. **Reporting to vigia stays in the `report.go` files** (the go-app-template's rule 12; decision
    0012): `report.go`, `internal/store/report.go` and `internal/watch/report.go`, each plugged in
    from its `init` through the hooks in `main.go`, `internal/store/store.go` and
    `internal/watch/config.go`; nothing else calls them. Off without `vigia_central`; the token
    variable must start with `VIGIA_CENTRAL_`. **To remove it**: delete the three `report.go`
    files and their `report_test.go`, the lines marked `remove this line with report.go` and the
    commented `vigia_central` keys in `config.example.yaml` and `worker.env.example` (`TestBuildsWithoutReport` does exactly that, then vets, builds and runs the app without
    goweb/report).

20. **The panel can run several replicas** (decision 0016). Accounts, tokens and ended sessions
    are files in the data directory or, with `RASTREIA_AUTH_DB`, tables only the panel's role
    reaches: the server and the `user` and `token` commands all go through `signInDB`, the
    worker refuses the variable. Nothing two replicas would disagree on stays in memory
    (`TestReplicas`).

## Releasing

- `VERSION` holds `X.Y.Z`; CI adds the build number (`X.Y.Z-BUILD`, in the footer and in
  `/release-notes.json`). Every version needs its `CHANGELOG.md` entry (`TestChangelogHasVersion`).
- Images go to `registry.gutocarvalho.net/images/rastreia`. Pin `X.Y.Z-BUILD` in deployments.

## Security checks

CI runs `go vet`, the `gofmt` check, the tests and govulncheck, and the shared security stage
from open/base/ci-templates. Before a release that
touches outbound requests, alert text or the panel, also review it by hand (`bolha-sec` modes 1+2).
