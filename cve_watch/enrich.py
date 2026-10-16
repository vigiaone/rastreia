"""Post-processing that adds fix information to findings that are about to be sent."""
from __future__ import annotations

import sys

from .http import get_json
from .model import Finding, Product
from .sources import nvd

DEBIAN_JSON = "https://security-tracker.debian.org/tracker/data/json"


def debian(findings: list[Finding], products: list[Product], cfg: dict) -> None:
    """Debian security tracker: fixed package version (or still open) per release."""
    pkgs = {p.name: p.debian_packages for p in products if p.debian_packages}
    todo = [f for f in findings if f.id.startswith("CVE-") and pkgs.get(f.product)]
    if not todo:
        return
    try:
        data = get_json(cfg.get("url", DEBIAN_JSON), timeout=180)
    except Exception as e:  # noqa: BLE001 - enrichment is best effort
        print(f"debian tracker failed: {e}", file=sys.stderr)
        return
    releases = cfg.get("releases", ["bookworm", "trixie"])
    for f in todo:
        for pkg in pkgs[f.product]:
            rels = data.get(pkg, {}).get(f.id, {}).get("releases", {})
            for rel in releases:
                r = rels.get(rel)
                if not r:
                    continue
                if r.get("status") == "resolved" and r.get("fixed_version") not in (None, "0"):
                    f.debian.append(f"{rel} {r['fixed_version']}")
                elif r.get("status") == "open":
                    f.debian.append(f"{rel} not yet")


def nvd_details(findings: list[Finding], cfg: dict) -> None:
    """Fill publication date and CVSS for findings that came only from KEV/GHSA."""
    for f in findings:
        if not f.id.startswith("CVE-") or (f.published and f.score):
            continue
        try:
            cve = nvd.lookup(f.id, cfg)
        except Exception as e:  # noqa: BLE001 - best effort
            print(f"nvd lookup {f.id} failed: {e}", file=sys.stderr)
            continue
        if not cve:
            continue
        score, sev, published = nvd.details(cve)
        if score and (f.score or 0) < score:
            f.score = score  # keep the vendor severity: it may rate higher than NVD
        f.published = min(d for d in (f.published, published) if d)
