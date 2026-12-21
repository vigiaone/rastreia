# 0002. Go, SQLite and two dependencies

- Status: Accepted
- Date: 2026-11-10

## Context

The Python version kept only what it needed to avoid sending an alert twice: for each sent id,
its product, score, KEV flag and the time. A panel that answers "what was found in the last
6 months, for which product, is there a fix?" needs the summary, dates, fixed versions, Debian
status and sources of every critical finding, including those recorded with `--init` and those
whose alert could not be sent. A JSON file rewritten on every run does not hold that well, and a
web server cannot read it safely while the checker writes it.

Our web apps follow open/base/go-app-template. The Python version had a "no third-party
dependencies" rule, which kept it installable anywhere with one interpreter.

## Decision

- The checker and the panel are one Go binary (`cve-watch` and `cve-watch serve`), built from
  the template. The checker keeps the Python command line, config file and behaviour; its tests
  are the Python tests translated, and the two were run side by side on the real sources with
  identical output before replacing it.
- State lives in one SQLite file in WAL mode, so the cron checker writes while the panel reads.
  The panel opens it read-only. The first run imports `state.json` once.
- Two dependencies are accepted: `github.com/BurntSushi/toml` (the config stays TOML, so existing
  installs keep their file) and `modernc.org/sqlite` (pure Go, so the binary stays static and
  the image distroless). The single static binary replaces "installable with one interpreter".

## Consequences

- The panel can show any period without the checker keeping anything else.
- Times are stored as UTC text with second precision, so text order is time order; keep it.
- The SQLite directory must be writable by both containers (uid 65532), even the read-only reader,
  because WAL needs its `-shm` file.
- Revisit if several checkers ever need to write at once, or the panel needs to write (product
  editing on the web will: then the panel opens the file read-write too).
