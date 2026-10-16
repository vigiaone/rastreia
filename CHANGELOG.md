# Changelog

All notable changes to cve-watch. Versions follow [SemVer](https://semver.org/).

## v0.1.0 — 2026-10-16

First public release.

### Added
- Sources: NVD API 2.0 (by CPE and keyword), CISA KEV, GitHub repository security advisories.
- Critical filter: CVSS ≥ 9.0, vendor severity CRITICAL, or listed in CISA KEV.
- Products fully defined in `config.toml`: CPEs, keywords, GitHub repos, KEV regexes, include/exclude regexes.
- Fix information on every alert: upstream fixed versions (GitHub advisories, NVD) and optional Debian
  security tracker status per release.
- Publication date and KEV date on every alert, with a "N days ago" counter. KEV-only findings get their CVSS
  score and publication date from NVD.
- Pluggable notifiers: Mastodon (direct message by default), Mattermost incoming webhook, e-mail (SMTP).
- Deduplication through a JSON state file; a finding is sent again only if it enters KEV or becomes critical.
- `--dry-run`, `--since`, `--init`, `--test-notifiers`, `--version`.
- Mandatory heartbeat to an Uptime Kuma push URL (`up`, or `down` with the reason when a source or a
  notifier fails); real runs refuse to start without it.
- Retries for transient NVD errors (404/503 under load).
- Third-party text is defanged: @mentions neutralised everywhere, Markdown escaped for Mattermost;
  secret-bearing URLs (webhooks, push) never appear in errors or heartbeat messages.
- systemd service and timer in `contrib/`.
