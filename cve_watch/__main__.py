"""cve-watch: alert on new critical (CVSS >= 9.0 or CISA KEV) vulnerabilities in watched products.

    python3 -m cve_watch -c config.toml [--dry-run] [--since 30d] [--init] [--test-notifiers]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tomllib
import urllib.parse
from datetime import datetime, timedelta, timezone

from . import __version__, enrich
from .http import request
from .model import Finding, Product
from .notifiers import NOTIFIERS
from .sources import SOURCES

OVERLAP = timedelta(days=2)  # re-scan a bit before the last run: NVD scores land late


def parse_since(s: str) -> timedelta:
    m = re.fullmatch(r"(\d+)([hd])", s)
    if not m:
        raise argparse.ArgumentTypeError("use e.g. 12h or 30d")
    n = int(m[1])
    return timedelta(hours=n) if m[2] == "h" else timedelta(days=n)


def load_state(path: str) -> dict:
    try:
        with open(path) as fh:
            return json.load(fh)
    except FileNotFoundError:
        return {"last_run": None, "seen": {}}


def save_state(path: str, state: dict) -> None:
    tmp = f"{path}.tmp"
    with open(tmp, "w") as fh:
        json.dump(state, fh, indent=1, sort_keys=True)
    os.replace(tmp, path)


def is_new(f: Finding, seen: dict) -> bool:
    """New id, or an already-sent one that got worse (entered KEV, or became critical)."""
    old = seen.get(f.id)
    if old is None:
        return True
    return (f.kev and not old.get("kev")) or (f.critical and not old.get("critical"))


def heartbeat_url(cfg: dict) -> str:
    """The heartbeat is mandatory: a watcher that dies silently is worse than none."""
    env = cfg.get("heartbeat", {}).get("url_env", "")
    url = os.environ.get(env, "") if env else ""
    if not url:
        raise SystemExit(f"cve-watch: heartbeat is required: set [heartbeat] url_env in the config "
                         f"and export ${env or 'CVEWATCH_KUMA_PUSH_URL'} (use --dry-run to test without it)")
    return url


def heartbeat(url: str | None, ok: bool, msg: str) -> None:
    if not url:
        return
    sep = "&" if "?" in url else "?"
    q = urllib.parse.urlencode({"status": "up" if ok else "down", "msg": msg[:200]})
    try:
        request(f"{url}{sep}{q}", retries=2)
    except Exception as e:  # noqa: BLE001 - heartbeat must never break the run
        print(f"heartbeat failed: {e}", file=sys.stderr)


def main() -> int:
    ap = argparse.ArgumentParser(prog="cve-watch")
    ap.add_argument("-c", "--config", default="config.toml")
    ap.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    ap.add_argument("--dry-run", action="store_true", help="print instead of notifying; state untouched")
    ap.add_argument("--since", type=parse_since, help="look back this far (e.g. 30d) instead of last run")
    ap.add_argument("--init", action="store_true", help="record current findings as seen without notifying")
    ap.add_argument("--test-notifiers", action="store_true", help="send a fake finding to every enabled notifier")
    args = ap.parse_args()

    with open(args.config, "rb") as fh:
        cfg = tomllib.load(fh)
    products = [Product(**p) for p in cfg["products"]]
    notifiers = [NOTIFIERS[n](c) for n, c in cfg.get("notifiers", {}).items() if c.get("enabled", True)]
    hb = None if args.dry_run or args.test_notifiers else heartbeat_url(cfg)
    state_path = cfg.get("state_file", "state.json")

    if args.test_notifiers:
        fake = Finding(id="CVE-0000-00000", product="cve-watch", summary="Test message, please ignore.",
                       score=10.0, urls=["https://nvd.nist.gov/"])
        for n in notifiers:
            n.send([fake])
            print(f"sent test via {n.name}")
        return 0

    state = load_state(state_path)
    now = datetime.now(timezone.utc)
    if args.since:
        since = now - args.since
    elif state["last_run"]:
        since = datetime.fromisoformat(state["last_run"]) - OVERLAP
    else:
        since = now - timedelta(days=int(cfg.get("first_run_days", 30)))

    merged: dict[str, Finding] = {}
    errors: list[str] = []
    source_failed = False
    for name, src_cfg in cfg.get("sources", {}).items():
        if not src_cfg.get("enabled", True):
            continue
        try:
            for f in SOURCES[name](products, since, src_cfg):
                key = next((k for k in [f.id, *f.aliases] if k in merged), f.id)
                merged[key].merge(f) if key in merged else merged.setdefault(key, f)
        except Exception as e:  # noqa: BLE001 - one source down must not hide the others
            errors.append(f"{name}: {e}")
            source_failed = True
            print(f"source {name} failed: {e}", file=sys.stderr)

    critical = sorted((f for f in merged.values() if f.critical), key=lambda f: (-(f.score or 0), f.id))
    fresh = [f for f in critical if is_new(f, state["seen"])]
    if fresh and cfg.get("sources", {}).get("nvd", {}).get("enabled", True):
        enrich.nvd_details(fresh, cfg.get("sources", {}).get("nvd", {}))
    if fresh and cfg.get("enrich", {}).get("debian", {}).get("enabled", True):
        enrich.debian(fresh, products, cfg.get("enrich", {}).get("debian", {}))
    print(f"since {since:%Y-%m-%d %H:%M}Z: {len(merged)} matched, {len(critical)} critical, {len(fresh)} new")

    if args.dry_run:
        from .notifiers.base import format_item
        for f in fresh:
            print("\n" + format_item(f) + f"\n  sources={','.join(sorted(f.sources))}")
        return 1 if errors else 0

    sent_ok = True
    if fresh and not args.init:
        failures = 0
        for n in notifiers:
            try:
                n.send(fresh)
            except Exception as e:  # noqa: BLE001
                failures += 1
                errors.append(f"notify {n.name}: {e}")
                print(f"notifier {n.name} failed: {e}", file=sys.stderr)
        sent_ok = failures < len(notifiers) or not notifiers

    if sent_ok:  # if every notifier failed, keep them unseen so the next run retries
        for f in fresh:
            state["seen"][f.id] = {"kev": f.kev, "critical": f.critical, "score": f.score,
                                   "product": f.product, "at": now.isoformat(timespec="seconds")}
    if not source_failed:  # otherwise re-scan the same window next time
        state["last_run"] = now.isoformat(timespec="seconds")
    save_state(state_path, state)

    heartbeat(hb, not errors, "; ".join(errors) or f"ok: {len(fresh)} new")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
