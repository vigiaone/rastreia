# 0012. Send the findings to a central platform

- Status: Accepted
- Date: 2026-12-19

## Context

rastreia runs on its own, with its panel and its own sign-in, and must keep doing so. Some
installations also want their findings on a central platform (vigia.one) beside other tools'
data, per organization. goweb's `report` package (its decision 0013) gives a queue in the
app's own database and a sender with retries, size limits and a token per installation.

## Decision

- An optional `vigia_central` table (`url`, `token_env`) in the config file turns it on. The
  token is only named, by a variable starting with `VIGIA_CENTRAL_`.
- `Record` queues each critical finding it stored, as stored after the merge, in the same
  transaction: a finding is on the platform's queue if and only if it is in the database.
- Only the worker sends (one sender per database). The one-off checker and `report-all` queue,
  and the worker sends what they queued. A change to `vigia_central` takes effect on restart.
- `rastreia report-all` queues every stored finding: the first time, or after the platform
  lost its data.
- A finding is cut to the platform's limits before it is queued; one that cannot be sent (a
  damaged row, an odd id) is skipped and logged. Only a database error fails `Record`: it runs
  after the alerts went out, and a rolled back run would alert again.
- A missing token is logged and the worker runs without sending: the alerts never depend on
  the platform.
- Queueing and sending never touch notify. Alerts go out once, on their own path, whatever the
  platform does (`TestReportingNeverAlerts`).
- The Python version does not send.

## Consequences

Turning it on and off is one table and a restart, and losing the platform costs no alert.
The data sent is the finding's public fields; the summary is cut at 4,000 bytes and the links
at 20. A new field means a new goweb `report` type version on both sides.
