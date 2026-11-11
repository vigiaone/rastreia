# 0004. A worker with its queue in SQLite, not cron

- Status: Accepted
- Date: 2026-11-11

## Context

The checker ran from cron, so how often it ran lived on the host (`/etc/cron.d`). The app is to be
run entirely from its web pages: the schedule, "check now", and next the credentials and the
notification channels. The web server faces the internet; the checker holds the secrets.

## Decision

- `cve-watch worker` is a long-running process (its own container, no published port) that
  replaces cron. Every 30 s it records that it is alive, puts back jobs whose lease ran out,
  queues what the schedule says is due, and runs the queue.
- The queue is a `jobs` table in the same SQLite file: kind, unique key, run time, state, lease,
  attempts, who asked, result. Claiming is one `UPDATE … RETURNING`. Unique keys
  (`check@<slot>`, `summary@<date>`, `check@manual`) make a slot run once even across restarts.
  A slot already covered by the last run (the old cron) is skipped; on the first start, a summary
  hour already past is marked done instead of sent.
- The schedule (`settings`) is changed on the panel by administrators and logged; editors may
  queue a check. The panel never runs sources or notifiers itself.
- Considered: asynq (needs Redis), River (needs PostgreSQL), gocron (schedules but keeps no queue
  or history). Each adds a service or loses state; SQLite is already here and the load is a few
  jobs a day.

## Consequences

- Nothing about scheduling is in cron or on the host any more; the worker must be running
  (the panel shows when it is not).
- Alerts can be held for maintenance (at most 36 h, inside the checker's two-day look-back).
- With the worker up, ad-hoc runs go through "check now", not the one-shot command (two fetchers
  could send the same alert twice). The one-shot `--dry-run` stays safe.
- Next: notification channels and credentials stored on the web, sealed so only the worker reads them.
