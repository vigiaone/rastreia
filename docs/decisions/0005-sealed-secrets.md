# 0005. Secrets sealed for the worker

- Status: Accepted
- Date: 2026-11-11

## Context

The app is to be configured on the web, credentials and notification channels included. The panel
faces the internet; the worker is the only part that needs the secrets (it calls the sources and
sends the alerts). Storing secrets the panel can read would make a panel break-in a secrets leak.

## Decision

- The worker has an X25519 key pair. Its private key comes from `CVE_WATCH_WORKER_KEY` (64 hex
  characters), given only to the worker's container and kept outside the data volume it shares
  with the panel. On each tick it publishes the public key in the database.
- The panel seals what an administrator types with that public key (NaCl sealed box,
  `internal/seal`, since 0.10 open/base/goweb `seal`) and stores only the sealed text. It cannot open it; no page shows it back.
- The worker opens the credentials on each run and puts them in the source tables, where they
  win over the `*_env` variables (a copy per run, so deleting one on the panel takes effect).
- A secret is sealed bound to its use (0.9.1): kind, field and destination values for a channel
  (`Kind.Binding`), the service for a credential. The panel cannot change the binding without the
  private key, so it cannot point a stored secret at another destination; the worker refuses a
  secret whose binding does not match where it is about to send it.
- Testing a credential is a job the worker runs; GitHub tokens with any scope are refused.

## Consequences

- Losing the worker key means typing the credentials again (they cannot be recovered); a new key
  makes the old sealed values unreadable, and the page then shows them as failing.
- The panel's own "Test" of a product still uses `CVE_WATCH_NVD_API_KEY` from its environment; it
  moves into the worker with the notification channels.
- Next: notification channels use the same sealing.
