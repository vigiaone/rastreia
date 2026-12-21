# 0006. Notification channels on the web, as declared kinds

- Status: Accepted
- Date: 2026-11-11

## Context

Mastodon, Mattermost and e-mail were set in config.toml with their secrets in the worker's
environment. The app is to be configured on the web, and adding a kind (Slack, Telegram, ntfy, a
signed webhook) should not mean new pages.

## Decision

- A kind is data (`internal/watch/kinds.go`; since 0.10 open/base/goweb `notify`, ADR 0007): name, label, a line about it and its fields, each
  with a type (text, url, secret, email, emails, int, bool, select), labels and help in pt and
  en, required, default, options, range. The panel's form and its checks are built from the
  fields; the worker builds the Notifier from the values. Secret fields are sealed for the worker
  (ADR 0005) and reach the Notifier under `"_"+key`, which config.toml refuses.
- Channels live in the database: kind, name, on/off, plain settings, sealed secrets, what they
  receive (alerts, daily summary, check failures). Each send is logged in `deliveries`.
- While no channel exists, config.toml's notifiers are used as before, so deploying changes
  nothing. "Import from config.toml" (a worker job: it has the secrets) creates the channels;
  from the first channel on, only the panel's channels count.
- Channels exist but none takes alerts: alerts are held (like a mute), not marked as sent.

## Consequences

- Adding a kind: a `Kind` in kinds.go, its Notifier in notify.go registered in `notifierKinds`,
  a sample in `kindSamples` (kinds_test.go) so `TestKindsContract` covers it, and its texts if
  it adds new error keys. No template changes.
- The secrets in the worker's environment can go once the channels are imported and tested.
