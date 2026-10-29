"""NVD API 2.0: critical CVEs per product (by CPE and by keyword)."""
from __future__ import annotations

import os
import time
import urllib.parse
from datetime import datetime, timedelta, timezone

from ..http import get_json
from ..model import Finding, Product

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MAX_WINDOW = timedelta(days=119)  # NVD rejects date ranges over 120 days


def _score(cve: dict) -> tuple[float | None, str]:
    best, sev = None, ""
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        for m in cve.get("metrics", {}).get(key, []):
            d = m.get("cvssData", {})
            s = d.get("baseScore")
            if s is not None and (best is None or s > best):
                best, sev = s, d.get("baseSeverity", "")
    return best, sev


def _desc(cve: dict) -> str:
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            return d.get("value", "")
    return ""


def _vulnerable(cve: dict, prefix: str) -> bool:
    """True if the CPE is itself marked vulnerable, not just the platform something runs on."""
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if m.get("vulnerable") and m.get("criteria", "").startswith(prefix):
                    return True
    return False


def _fixed_in(cve: dict, prefix: str) -> list[str]:
    """First fixed versions (versionEndExcluding) declared for the vulnerable CPE ranges."""
    out = []
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                v = m.get("versionEndExcluding")
                if m.get("vulnerable") and m.get("criteria", "").startswith(prefix) and v and v not in out:
                    out.append(v)
    return out


def _query(params: dict, api_key: str | None) -> list[dict]:
    out, start = [], 0
    headers = {"apiKey": api_key} if api_key else {}
    while True:
        q = dict(params, startIndex=start, resultsPerPage=2000)
        # NVD answers transient 404/503 under load: retry those too.
        data = get_json(f"{API}?{urllib.parse.urlencode(q)}", headers=headers, timeout=60, retries=4,
                        retry_on=(403, 404, 429, 500, 502, 503, 504))
        out += [v["cve"] for v in data.get("vulnerabilities", [])]
        start += data.get("resultsPerPage", 0)
        # Public rate limit is 5 requests / 30 s without a key, 50 with one.
        time.sleep(1.0 if api_key else 6.5)
        if start >= data.get("totalResults", 0) or not data.get("resultsPerPage"):
            return out


def fetch(products: list[Product], since: datetime, cfg: dict) -> list[Finding]:
    api_key = os.environ.get(cfg.get("api_key_env", "NVD_API_KEY")) or None
    now = datetime.now(timezone.utc)
    # Old CVEs get re-analysed all the time; only alert on recently published ones.
    oldest = now - timedelta(days=int(cfg.get("max_age_days", 90)))
    findings: list[Finding] = []
    for p in products:
        searches = [{"virtualMatchString": c} for c in p.cpes] + [{"keywordSearch": k} for k in p.keywords]
        for s in searches:
            frm = since
            while frm < now:
                to = min(frm + MAX_WINDOW, now)
                params = dict(s, cvssV3Severity="CRITICAL",
                              lastModStartDate=frm.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                              lastModEndDate=to.strftime("%Y-%m-%dT%H:%M:%S.000Z"))
                for cve in _query(params, api_key):
                    desc = _desc(cve)
                    published = datetime.fromisoformat(cve["published"]).replace(tzinfo=timezone.utc)
                    if published < oldest or not p.accepts(desc):
                        continue
                    cpe = s.get("virtualMatchString")
                    if cpe and not _vulnerable(cve, cpe):
                        continue
                    score, sev = _score(cve)
                    findings.append(Finding(
                        id=cve["id"], product=p.name, summary=desc, score=score, severity=sev,
                        kev="cisaExploitAdd" in cve, published=published,
                        updated=datetime.fromisoformat(cve["lastModified"]).replace(tzinfo=timezone.utc)
                        if cve.get("lastModified") else None, fixed=_fixed_in(cve, cpe) if cpe else [],
                        urls=[f"https://nvd.nist.gov/vuln/detail/{cve['id']}"], sources={"nvd"}))
                frm = to
    return findings


def lookup(cve_id: str, cfg: dict) -> dict | None:
    """Fetch one CVE by id (used to fill score/date for KEV-only findings)."""
    api_key = os.environ.get(cfg.get("api_key_env", "NVD_API_KEY")) or None
    res = _query({"cveId": cve_id}, api_key)
    return res[0] if res else None


def details(cve: dict) -> tuple[float | None, str, datetime]:
    score, sev = _score(cve)
    return score, sev, datetime.fromisoformat(cve["published"]).replace(tzinfo=timezone.utc)
