"""GitHub repository security advisories (where SUSE/Rancher and Mastodon publish first)."""
from __future__ import annotations

import os
import re
from datetime import datetime

from ..http import get_json
from ..model import Finding, Product

API = "https://api.github.com/repos/{repo}/security-advisories?state=published&per_page=100&sort=updated&direction=desc"


def _score(adv: dict) -> float | None:
    scores = [(adv.get(k) or {}).get("score") for k in ("cvss", "cvss_severities")]
    sev = adv.get("cvss_severities") or {}
    scores += [(sev.get(k) or {}).get("score") for k in ("cvss_v3", "cvss_v4")]
    scores = [s for s in scores if isinstance(s, (int, float)) and s > 0]
    return max(scores) if scores else None


def fetch(products: list[Product], since: datetime, cfg: dict) -> list[Finding]:
    token = os.environ.get(cfg.get("token_env", "GITHUB_TOKEN"))
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    findings = []
    for p in products:
        for repo in p.github_repos:
            for adv in get_json(API.format(repo=repo), headers=headers):
                updated = datetime.fromisoformat(adv["updated_at"].replace("Z", "+00:00"))
                if updated < since:
                    break  # sorted by update time, newest first
                text = f"{adv.get('summary', '')} {adv.get('description', '')}"
                if not p.accepts(text):
                    continue
                fixed, unfixed = [], False
                for v in adv.get("vulnerabilities") or []:
                    pv = re.sub(r"[<>=v\s]", "", v.get("patched_versions") or "")
                    if not pv:
                        unfixed = True
                    for x in pv.split(","):
                        if x and x not in fixed:
                            fixed.append(x)
                f = Finding(id=adv.get("cve_id") or adv["ghsa_id"], product=p.name,
                            summary=adv.get("summary", ""), score=_score(adv),
                            severity=adv.get("severity") or "",
                            urls=[adv["html_url"]], aliases={adv["ghsa_id"]}, sources={"ghsa"},
                            fixed=fixed, unfixed=unfixed, updated=updated,
                            published=datetime.fromisoformat(adv["published_at"].replace("Z", "+00:00"))
                            if adv.get("published_at") else None)
                findings.append(f)
    return findings
