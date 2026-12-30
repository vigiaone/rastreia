# 0017. A product can alert below 9 and before NVD's analysis

- Status: Accepted
- Date: 2026-12-30

## Context

CVE-2026-136270 (glibc, 7.8, local root) sent no alert, for two reasons: the threshold is 9 for every
product, and NVD had not analysed it 22 days after publication. With no CPE the alert searches cannot
see a CVE, and the "not analysed yet" list never alerts.

Measured on 90 days, CVEs scored 7 or more: glibc's own CNA 4, OpenSSL's 14, OpenSSH about 5; the
Linux kernel's CNA more than 730, up to 198 in one day.

## Decision

Two keys per product, in the config file only: `min_score` (default 9) and `before_analysis` (default
off). "Critical" keeps its meaning everywhere (9 or more, vendor CRITICAL, KEV); what alerts below it is
"high". A product with `cna` takes unanalysed CVEs only from that publisher, since its name also shows up
in CVEs of software that uses it; without `cna`, its name decides.

A new or changed rule starts silent, over the whole `max_age_days` window (meta key `alert_rules`).
What the usual searches find critical, and what is in KEV, is still sent. A critical one recorded in silence
before NVD's analysis alerts once NVD analyses it, as it would without the rule (meta key `alerts_owed`). Only NVD holds the first
run open: another source being down does not prolong the silence.

## Consequences

- One more NVD search per CNA (or name part) of each product with `before_analysis`.
- High findings are stored, shown on the panel and reported to the central platform like the others,
  with their score.
- The kernel can lower `min_score`, but with `before_analysis` it would flood the channels.
