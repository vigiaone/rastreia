# 0009. PostgreSQL in production, SQLite kept for tests and import

- Status: Accepted
- Date: 2026-12-17
- Amends: [0002](0002-go-and-sqlite.md) (where state lives)

## Context

The security apps (rastreia, atualiza, registra, vigia) are getting a standard: YAML config
merged with the database, a write API, a CLI, an MCP server and a Terraform provider over that
API. Guto decided to standardize their databases on PostgreSQL now rather than later, one
database per app, on a PostgreSQL container next to the apps on kuma (`pg-kuma`, infra-config
`postgres/kuma-setup.sh`): vigia must not depend on a database it watches, and kuma is outside
the internal network. goweb 0.11 runs its stores on both (its decision 0010).

## Decision

- `CVE_WATCH_DB` is a `postgres://` DSN in production, or a SQLite file path. It also wins over
  `database` in config.toml, because a DSN carries a password and secrets never go in the file.
  With PostgreSQL, `CVE_WATCH_DATA` (accounts, API tokens) must be set: there is no file
  directory to fall back to.
- The SQL is written once, with `?`, and rebound for PostgreSQL. What only one database has is
  bridged in the schema (`instr` as a PostgreSQL function over `strpos`) or in one branch
  (`json_each` / `jsonb_array_elements_text`). Upserts name the target table's columns, and
  "keep the best value" is a `CASE`, so both accept them.
- PostgreSQL gets real types: `BOOLEAN` flags, `DOUBLE PRECISION` scores, `TIMESTAMPTZ` times
  (written as UTC text, read with goweb's `dbkit.ParseTime`). Migrations are versioned
  (`rastreia-1`, after goweb's); a released one is never edited.
- SQLite stays: the tests run on both (CI has a postgres service), a laptop needs no server,
  and `rastreia db import <file.db>` copies a SQLite database into a fresh PostgreSQL one in one
  transaction (refusing a target with data), converting types and moving identity sequences.

## Consequences

- Moving production is: stop the worker and web, back up, `db import`, start them with the DSN.
  The SQLite file is left as it was, so going back is the old image with the old settings.
- A store change must pass on both databases (`GOWEB_TEST_BACKEND=postgres` in CI).
- Dropping SQLite altogether (tests on PostgreSQL only) is possible later and would remove the
  branches; it is not worth losing offline tests now.
