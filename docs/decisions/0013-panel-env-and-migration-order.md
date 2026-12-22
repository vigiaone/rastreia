# 0013. The panel stays on CVE_WATCH_* for now; goweb's migrations come first

- Status: Superseded by [0014](0014-panel-in-rastreia-yaml.md) for the panel, the prefix and TOML; the migration order stands
- Date: 2026-12-21
- Amends: [0010](0010-yaml-config.md) ("The panel does not read the file")

## Context

open/base/go-app-template (its decision 0002, rule 2) wants YAML first: one `<app>.yaml` holds
every setting, the sign-in included, and the environment only places and secrets. rastreia's
checker and worker read `rastreia.yaml` (0010), but the panel (`rastreia serve`) and the
`user`/`token` commands still take every setting from `CVE_WATCH_*` variables, and the sign-in
may come from a second YAML file (`CVE_WATCH_AUTH_CONFIG`, 0.24.0). Moving the panel to the file
changes what every installation sets, and so do two other pending changes: the variables'
prefix (`CVE_WATCH_` from the old name, `RASTREIA_` to come) and the end of the TOML reader
(`config.toml` is still the checker's default, `config.example.toml` and BurntSushi/toml stay).

The template also says goweb's migrations come after the app's first ones (rule 3). On
PostgreSQL, rastreia's `store.Migrations()` puts goweb's `jobs`, `creds` and `notify` steps
before `rastreia-1`, then `confkit` and `report` after it. On SQLite the app's schema opens
first, then goweb's (`store.Open`). Both orders are released and installations have applied them.

## Decision

- The panel stays configured by `CVE_WATCH_*` variables, with the sign-in from
  `CVE_WATCH_AUTH_CONFIG` when set. The `user` command builds its local provider from that
  same sign-in config, as the server does (0.24.2).
- The panel moves to the file in one breaking release, together with the `CVE_WATCH_` to
  `RASTREIA_` rename and the removal of the TOML reader, so operators rewrite their
  configuration once. Until then no new panel setting is added as a variable when it can wait.
- Both orders (PostgreSQL migrations, SQLite schemas) are released and stay as they are: new steps go at the end, whatever
  package they come from. It is not reordered to match the template.

## Consequences

- rastreia keeps two places for settings (variables for the panel, the file for the worker)
  until that release, which needs an upgrade note and a migration path (`rastreia config
  import` already turns `config.toml` into YAML).
- A fresh rastreia database differs from a template app's in step order only; pgkit applies by
  name, so nothing depends on it. Revisit only if goweb ever needs its steps after the app's.
