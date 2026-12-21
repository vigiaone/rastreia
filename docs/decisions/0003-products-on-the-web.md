# 0003. Products on the web, beside config.toml

- Status: Accepted
- Date: 2026-11-10

## Context

Adding a product meant editing `config.toml` on the server. The panel already has sign-in with
levels (open/base/goweb), and the checker already writes the product list to SQLite on each run.

## Decision

- Products have an origin. `file` products come from `config.toml`; each run rewrites them, and
  the panel shows them read-only. `web` products are created on the panel by editors and
  administrators and stored in the same `products` table with who and when.
- Each run merges web products (not paused) into the file's. Names are unique; a name in the file
  always wins, also when it appears in the file after the web product was made.
- A new web product's first run is silent: what it finds is recorded as seen (`reason = init`)
  instead of sent, so adding a product sends no burst of old CVEs.
- The panel now opens the database read-write, and writes only products. SQLite in WAL mode with a
  busy timeout handles the panel and the cron checker writing at different moments.
- The Test button calls the sources from the panel, in parallel, within 25 s; what does not answer
  in time is reported as such. Keys for it come from the panel's environment, never from a form.

## Consequences

- No more server edits to watch something new; `config.toml` remains the place for the baseline.
- A web product can be moved to the file by copying the TOML block the form shows (then delete the
  web one; the file one wins meanwhile).
- Revisit if several people edit at once (no edit conflicts are detected: last save wins).
