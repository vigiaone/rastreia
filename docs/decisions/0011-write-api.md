# 0011. A write API for products and "check now", locked where the file rules

- Status: Accepted
- Date: 2026-12-17
- Amends: [0008](0008-read-only-api.md) (the API only read)

## Context

The family's standard (0009, 0010) ends in a CLI, an MCP server and a Terraform provider, all
over each app's API. rastreia's API only read. The config file (0010) is the source for what
it sets; what is made elsewhere lives in the database, and the file wins. goweb gives the
pieces: token scopes and `RequireScope` (Bearer only, an `api-write` event per request, its
decision 0009), `api.ManagedByFile` and the field errors (its decision 0011).

## Decision

- Writes, behind `RequireScope`, never a browser session (the API has no CSRF):
  - `products:write`: `POST /products`, `PUT /products/{name}`, `DELETE /products/{name}`.
  - `checks:write`: `POST /checks` queues a check, as the panel's button; the worker runs it.
- A product made through the API is a "web" product, as the panel's: the same rules
  (`checkProduct`, shared with the form), the same silent first run, `created_by`
  `token:<name>`. Names are unique without regard to case, across the file and the database.
- What the file sets is read-only: a write to a file product answers 409 `managed_by_file`.
  The panel does not read the file, so the worker writes the file's products to the database
  at start and on each reload (`SyncFileProducts`), not only on each check: a name the file
  just took is locked within a tick. When the file takes a web product's name, the row becomes
  the file's (as before): no hidden duplicate is left to clean up.
- `PUT` replaces every setting, `paused` included, and keeps the name (the key). `DELETE`
  needs no pause first: that step guards a click, not a program. `GET /products/{name}` and
  the list return every field, so a client that writes what it read changes nothing.
- The worker reports the file's state (format, products, when read, the last refusal,
  started on the last good copy) through the database; `GET /config` and the settings page
  show it. The refusal's text is shown on the page to administrators only.

## Not in this decision

- Notification channels and credentials stay panel-only: their secrets are sealed for the
  worker in the browser's form (0005), which an API would have to do as well. The file's
  notifiers are still used only while no channel exists (0006), not merged with the channels.
- The schedule stays on the panel.

## Consequences

- A token for Terraform holds `read` and `products:write` (a token with scopes reads only if it
  holds `read`). Read tokens made before keep working unchanged.
- The edge (nginx, Anubis, the WAF) must pass `PUT` and `DELETE` with JSON bodies holding
  regexes, and `%2F` in a path segment (a product name like `QEMU / KVM`).
