# 0015. 1.0: settings only in rastreia.yaml; no CVE_WATCH_* names, no TOML

- Status: Accepted
- Date: 2026-12-21
- Supersedes: [0014](0014-panel-in-rastreia-yaml.md) where it keeps the variables, the old
  names and TOML for 0.x (the rest of 0014 stands: one file, the `panel:` section, the reload,
  the panel's own last good copy, the `*_env` refusals)

## Context

0014 (0.25) put the panel in `rastreia.yaml`'s `panel:` section and promised three removals for
1.0: the settings as variables, the `CVE_WATCH_*` names and the TOML reader. Production moved the
same day: `web.env` holds only `RASTREIA_SECRET`, `RASTREIA_AUTH_KEY`, `RASTREIA_DATA`,
`RASTREIA_CONFIG`, `RASTREIA_NVD_API_KEY` and the two `CVE_WATCH_LOGIN_*` names `auth.yaml`
chose; `db.env` `RASTREIA_DB`; `worker.env` `RASTREIA_WORKER_KEY`; the logs show no old name.
`rastreia.yaml` exists, so web-setup.sh's one `config import` is skipped. A removed name that is
still set would be read by nobody and fail later and quietly (a panel on defaults, a worker on
the wrong database), which is worse than not starting.

## Decision

- **Settings only from the file.** The panel's settings come from the `panel:` section of the
  file `RASTREIA_CONFIG` names, else `rastreia.yaml`, for `serve` and the `user` and `token`
  commands; a key the file leaves out takes its default, never a variable. The environment keeps
  places and secrets only: `RASTREIA_LISTEN`, `RASTREIA_DATA`, `RASTREIA_DB`, `RASTREIA_CONFIG`,
  `RASTREIA_SECRET`, `RASTREIA_AUTH_KEY`, the worker's `RASTREIA_WORKER_KEY` and
  `RASTREIA_INSTANCE_NAME`, and the variables the `*_env` keys name (by default
  `RASTREIA_NVD_API_KEY`, `RASTREIA_GITHUB_TOKEN`, `RASTREIA_CLIENT_SECRET`: secrets).
- **Refuse, never ignore.** Every process except `-healthcheck` stops at start, exit 2, while
  any of these is set (not empty): a setting's old variable (`RASTREIA_LANG` → "set
  `panel.lang`"), or one of the names rastreia itself read as `CVE_WATCH_<suffix>` up to 0.25
  (`CVE_WATCH_DB` → "rename it to `RASTREIA_DB`", or the key for a setting). All are named at
  once, never a value. An old name is refused even beside its new one. Names a configuration
  chose are never refused (`CVE_WATCH_LOGIN_CLIENT_ID` in a providers file, `CVEWATCH_*` in the
  worker's sections); a `*_env` key that names one of the old names is refused at load instead.
- **YAML only.** A `.toml` path (`-c`, `RASTREIA_CONFIG`, `config check`) fails with how to
  convert it; `config import` answers that a 0.25 image does it. `config.example.toml` and
  BurntSushi/toml leave. `-c` defaults to `RASTREIA_CONFIG`, else `rastreia.yaml`.
- **Identities stay**: the API token prefix `cve-watch_`, the cookies `__Host-rastreia*` and
  `cve-watch-lang`, `users.json`/`tokens.json`/`sessions.json`, the default `cve-watch.db`, the
  database and its tables, the notifiers' idempotency keys `cve-watch-*`, the TOTP sealing key
  (sha256 of `RASTREIA_AUTH_KEY`) and goweb's prefix `RASTREIA`. `TestProductionIdentity`
  compares the sign-in with 0.24.3's `auth.FromEnv("CVE_WATCH")` and pins literals;
  `TestDefaultDatabaseName`, `TestStoreNames` and the notifier golden file pin the rest.
  Renaming any of them is its own decision, with a migration.
- `RASTREIA_INSTANCE_NAME` stays a worker variable for now (a follow-up makes it a key);
  `TestOnlySettingsAndPlacesAsked` keeps every other name the panel reads either a key or a
  place or secret.

## Consequences

- Upgrading is renaming: a forgotten variable is named at the first start, before anything runs.
- A development panel needs a `rastreia.yaml`; `config.example.yaml` is one.
- A pre-0.25 install converts its `config.toml` once with a 0.25 image, then upgrades.
- infra-config's web-setup.sh step 7 can no longer make `rastreia.yaml` from `config.toml` with a
  1.0 image (CHANGELOG 1.0.0, "Upgrading").
