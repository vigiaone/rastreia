"""CISA Known Exploited Vulnerabilities catalog."""
from __future__ import annotations

import re
from datetime import datetime

from ..http import get_json
from ..model import Finding, Product

FEED = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def fetch(products: list[Product], since: datetime, cfg: dict) -> list[Finding]:
    data = get_json(cfg.get("url", FEED), timeout=60)
    findings = []
    for v in data.get("vulnerabilities", []):
        added = datetime.fromisoformat(v["dateAdded"]).replace(tzinfo=since.tzinfo)
        if added < since:
            continue
        label = f"{v.get('vendorProject', '')} {v.get('product', '')}"
        text = f"{label} {v.get('vulnerabilityName', '')} {v.get('shortDescription', '')}"
        for p in products:
            if p.kev and any(re.search(rx, label, re.I) for rx in p.kev) and p.accepts(text):
                findings.append(Finding(
                    id=v["cveID"], product=p.name,
                    summary=f"{v.get('vulnerabilityName', '')}. {v.get('shortDescription', '')}".strip(),
                    kev=True, kev_added=added, urls=[f"https://nvd.nist.gov/vuln/detail/{v['cveID']}"], sources={"kev"}))
    return findings
