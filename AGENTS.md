# AGENTS.md — cve-watch

A dependency-free Python watcher (3.11+, standard library only) that reads NVD, CISA KEV, GitHub
security advisories and, optionally, the Debian security tracker, keeps only critical findings
for the products in `config.toml`, and sends each one once to Mastodon, Mattermost and/or e-mail.
The [README](README.md) documents configuration, secrets, scheduling and limitations.

## Commands

```sh
python3 -m compileall -q cve_watch                 # what CI runs
python3 -m unittest discover -s tests -v           # what CI runs (Python 3.11 and 3.13)
python3 -m cve_watch -c config.toml --dry-run --since 30d   # real sources, sends nothing, touches no state
```

## Map

| Path | What it holds |
|---|---|
| `cve_watch/__init__.py` | `__version__` (the package version; `pyproject.toml` reads it) |
| `cve_watch/__main__.py` | CLI, state file and run log, `why`/`is_new` (when to (re)send), daily summary, heartbeat |
| `cve_watch/model.py` | `Product` and `Finding` |
| `cve_watch/sources/` | `nvd.py`, `kev.py`, `ghsa.py`; registered in `SOURCES` |
| `cve_watch/notifiers/` | `base.py` (`Notifier`, `secret`, `format_item`), `mastodon.py`, `mattermost.py`, `email.py`; registered in `NOTIFIERS` |
| `cve_watch/enrich.py` | extra NVD details and Debian tracker fix status for new findings |
| `cve_watch/http.py` | the one HTTP helper every source and notifier uses |
| `tests/test_core.py` | unit tests (no network) |
| `config.example.toml` | example products and notifiers |
| `contrib/` | hardened systemd service and timer |
| `.claude/skills/security-audit/` | third-party skill (see its `UPSTREAM`); do not edit here |

## Rules a change must keep

1. **No third-party dependencies.** `dependencies = []` in `pyproject.toml`; standard library only.
2. **No secrets in config.** Settings that need one end in `_env` and hold the name of an
   environment variable; never read a secret value from `config.toml`.
3. **Each finding is sent once**, and again only when it gets worse (enters KEV or becomes
   critical). If every notifier fails, findings are not marked as sent so the next run retries;
   one failing notifier does not block the others.
4. **`--dry-run` sends nothing and does not write state.**
5. **Adding a product is configuration, not code.** A new source or notifier is a module
   registered in its package `__init__.py`; a notifier documents its `[notifiers.<name>]` table
   in the README.
6. **Tests stay offline**; a behavior change comes with a test in `tests/`.
7. Everything in English.

## Releasing

- The version lives in `cve_watch/__version__` (SemVer). Every release gets an entry in
  `CHANGELOG.md` as `## vX.Y.Z — YYYY-MM-DD` with `Fixed` / `Added` / `Changed` subsections,
  written for the people who run it.

## Security checks

CI runs the tests on Python 3.11 and 3.13 and the shared security stage from
`open/gcn/ci-templates`: gitleaks and trivy block; semgrep, yamllint and poutine report.
