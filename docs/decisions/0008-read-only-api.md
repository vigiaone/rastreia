# 0008. A read-only API with tokens

- Status: Accepted
- Date: 2026-11-19

## Context

Guto wants to ask cve-watch from a terminal or an agent ("what is critical this week", "PHP
CVEs NVD has not analysed") without a browser, with a token kept in the vault. Every page needs
sign-in (rule 13) and sign-in code lives in open/base/goweb.

## Decision

- `/api/v1` serves, as JSON, what the panel shows: findings, pending CVEs, products, health,
  one CVE. Only `GET`; nothing writes, configures, or shows a secret.
- Tokens are goweb's (`auth.Tokens`, `RequireToken`, its decision 0008): viewer level, never a
  session, so they can't reach a page or a form; only a hash is stored. They are made with
  `cve-watch token add|list|revoke` in the panel's container, next to the accounts file. A page to
  manage them can come later, shown as a mockup first.
- Every `/api/` path is behind the token, unknown ones too (a JSON 404 only after it). Errors
  are JSON codes and logged, never detail (rule 8); answers are `no-store` and carry the security
  headers like the pages.

## Consequences

The API reuses the panel's queries, so it can't drift from what the page shows. A write API would
be a new decision (scopes, audit). atualiza is to get the same thing next, with the same goweb
tokens.
