# 0007. The worker's code lives in goweb, shared with atualiza

- Status: Accepted
- Date: 2026-11-11

## Context

0.7 to 0.9 built a worker configured on the web: schedule and job queue in SQLite, secrets
sealed for the worker, credentials, notification channels. atualiza needs the same, and none of
that code is about CVEs. Copying it would mean fixing every bug twice (the 0.9.1 fix that binds a
sealed secret to its destination is the example).

## Decision

- The code moves to open/base/goweb 0.5 as packages: `sqlitekit` (open WAL/read-only, add
  columns), `jobs` (`Schedule`, queue, `Runner`), `seal`, `creds`, `notify` (kinds as data,
  text-only transports, channels and deliveries). cve-watch imports them; goweb's ADR 0006
  describes them.
- cve-watch keeps what is about CVEs: sources, findings, products, and what messages say.
  `watch.Channel` formats alerts and summaries per kind and hands text to the transport.
- Tables, columns and the stored schedule JSON stay as 0.9 wrote them (`summary`,
  `summary_hour` are the daily job's keys), so an existing database opens unchanged. Two things
  move: the worker's pulse goes to `jobs_meta` and "credential in use" to `credentials_in_use`
  (the worker writes both on each tick).
- `testdata/notifier-requests.golden` pins the requests the notifiers send; the move kept it
  byte for byte, and the dry run matched the Python version (38/5/5) after it.

## Consequences

- A fix to scheduling, sealing or sending is made in goweb, released, and taken with `go get`.
- New kinds (Slack, Telegram, ntfy, webhook, Discord, XMPP: goweb's roadmap) arrive for both
  apps; cve-watch adds only their text in `Channel.Send`.
- Shared settings pages (schedule, credentials, notifications) are a later goweb step; until
  then each app keeps its own templates.
