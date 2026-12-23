# 0016. The panel can run several replicas

- Status: Accepted
- Date: 2026-12-23

## Context

The local accounts, the API tokens and the ended sessions were files in `RASTREIA_DATA`, so the
panel had to be one container. Everything else was already in the database (0009), and the checks
are the worker's, which stays one.

## Decision

`RASTREIA_AUTH_DB` puts them in a database, with a PostgreSQL role the worker does not have:
[decision 0005 of go-app-template](https://gitlab.gutocarvalho.net/open/base/go-app-template/-/blob/main/docs/decisions/0005-panel-state-in-a-database.md),
as it is. It holds a password, so it is a variable (0015), not a key of `rastreia.yaml`. Without it
nothing changes.

## Consequences

- The panel can be replaced without a gap.
- After going back to the files, an account disabled or a token revoked meanwhile works again.
