# 0010. The configuration file is YAML, and the worker reloads it

- Status: Accepted; amended by [0013](0013-panel-env-and-migration-order.md) and [0014](0014-panel-in-rastreia-yaml.md) (the panel reads the file; TOML deprecated)
- Date: 2026-12-17
- Amends: [0002](0002-go-and-sqlite.md) (config.toml)

## Context

The security apps (rastreia, atualiza, registra, vigia) are getting one standard (see 0009):
one YAML file per app, secrets out of it, the file wins over the database, and a pipeline that
writes the file while the app reads it again. Items from the file are read-only on the panel;
items made on the panel (or later by the API, CLI, MCP or Terraform) live in the database.
rastreia already has the two origins for products (0003): the file's are read-only on the
panel and the panel's are merged in. Notifiers are not merged yet: the file's are used only while
no channel exists on the panel (0006). This decision changes the file's format and its loading;
merging notifiers and showing the file's state on the panel come with the write API (stage 2c). goweb's `confkit` does the YAML side for every app: strict
decoding (unknown keys refused, one document), values never echoed in errors, and a `Reloader`
that refuses an empty, missing or invalid file and keeps the config in force.

## Decision

- The file is `rastreia.yaml`. The format follows the name (`.yaml`/`.yml`); any other name is
  read as TOML, so `config.toml` installs keep working until they move.
- Both formats decode into the same `Config` and go through the same checks. A `*_env` value
  that is not a variable name is refused, without repeating the value (it may be a pasted secret).
- `rastreia config import config.toml` prints the same configuration as YAML (and checks that it
  loads back the same); `rastreia config check <file>` validates a file as the worker would.
- The worker checks the file at the start of every tick (30 s) and takes a changed file between
  jobs, never during one. A refused file is logged once and the config in force stays. Two
  things are read only at start: `database` (and `CVE_WATCH_DB` wins over it anyway) and
  `daily_summary.timezone` as the default schedule's zone, which matters only before a schedule
  is saved on the panel.
- The worker keeps the last file it accepted in the database (goweb `confkit.DBLastGood`). When
  `CVE_WATCH_DB` is set, a restart on a broken file starts on that copy and logs why; without it
  (development) the file names the database and must load.
- The panel's "same block in the file" for a web product is a YAML list item.

## Consequences

- The pipeline writes `rastreia.yaml` (atomically: temporary name, then `mv`) and no one
  restarts anything. A bad push shows in the worker's log, not as an outage, including across a
  restart. A container must mount the file's directory, not the file: a bind-mounted file keeps
  the old inode after an `mv` and the worker would never see the change.
- `config.example.yaml` and `config.example.toml` must describe the same configuration
  (`TestYAMLMatchesTOML`); the TOML example goes away with the TOML reader.
- The panel does not read the file. Products from it appear there after the next check, as
  before; a "file changed / refused" notice on the panel needs the worker to report it, which
  comes with the write API (stage 2c).
