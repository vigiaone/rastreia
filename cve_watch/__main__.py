"""cve-watch: alert on new critical (CVSS >= 9.0 or CISA KEV) vulnerabilities in watched products.

    python3 -m cve_watch -c config.toml [--dry-run] [--since 30d] [--init] [--test-notifiers]
    python3 -m cve_watch -c config.toml --daily-summary [--dry-run]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tomllib
import urllib.parse
from datetime import datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo

from . import __version__, enrich
from .http import SourceUnavailable, request
from .model import Finding, Product
from .notifiers import NOTIFIERS
from .sources import SOURCES

OVERLAP = timedelta(days=2)  # re-scan a bit before the last run: NVD scores land late
RUNS_KEPT = timedelta(days=14)  # run log in the state file, read by --daily-summary

DAILY_DEFAULTS = {
    "timezone": "UTC",
    "subject": "daily summary {date}",
    "ok": "✅ No critical security problems were found on {date} ({runs} checks).",
    "incomplete": "⚠️ cve-watch could not confirm {date}: {failed} of {runs} checks failed. "
                  "Critical problems may have been missed.",
    "no_runs": "⚠️ cve-watch did not run on {date}. Critical problems may have been missed.",
}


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
        return {"last_run": None, "seen": {}, "runs": []}


def save_state(path: str, state: dict) -> None:
    tmp = f"{path}.tmp"
    with open(tmp, "w") as fh:
        json.dump(state, fh, indent=1, sort_keys=True)
    os.replace(tmp, path)


def why(f: Finding, seen: dict) -> str:
    """Why f should be sent: "new" id, already sent but now in "kev", or now "critical"; "" = skip."""
    old = seen.get(f.id)
    if old is None:
        return "new"
    if f.kev and not old.get("kev"):
        return "kev"
    if f.critical and not old.get("critical"):
        return "critical"
    return ""


def is_new(f: Finding, seen: dict) -> bool:
    """New id, or an already-sent one that got worse (entered KEV, or became critical)."""
    return bool(why(f, seen))


def record_run(state: dict, now: datetime, ok: bool) -> None:
    runs = [r for r in state.get("runs", []) if datetime.fromisoformat(r["at"]) > now - RUNS_KEPT]
    state["runs"] = runs + [{"at": now.isoformat(timespec="seconds"), "ok": ok}]


def day_report(state: dict, day_start: datetime, day_end: datetime) -> dict:
    """Alerts sent and checks run in [day_start, day_end)."""
    def inside(ts: str) -> bool:
        return day_start <= datetime.fromisoformat(ts) < day_end
    runs = [r for r in state.get("runs", []) if inside(r["at"])]
    return {"alerts": sum(1 for v in state.get("seen", {}).values() if inside(v["at"])),
            "runs": len(runs), "failed": sum(1 for r in runs if not r["ok"])}


def summary_text(rep: dict, date: str, dcfg: dict) -> str | None:
    """None when alerts were sent that day: they already said everything."""
    if rep["alerts"]:
        return None
    key = "no_runs" if not rep["runs"] else "incomplete" if rep["failed"] else "ok"
    return dcfg[key].format(date=date, **rep)


def daily_summary(cfg: dict, notifiers: list, state_path: str, dry_run: bool) -> int:
    dcfg = DAILY_DEFAULTS | cfg.get("daily_summary", {})
    tz = ZoneInfo(dcfg["timezone"])
    today = datetime.now(tz).date()
    yesterday = today - timedelta(days=1)
    start = datetime.combine(yesterday, time(), tz)
    rep = day_report(load_state(state_path), start, datetime.combine(today, time(), tz))
    date = yesterday.strftime(dcfg.get("date_format", "%Y-%m-%d"))
    text = summary_text(rep, date, dcfg)
    print(f"{yesterday}: {rep['alerts']} alerts, {rep['runs']} checks, {rep['failed']} failed")
    if text is None or dry_run:
        print(text or "alerts were sent that day; no summary")
        return 0
    failures = 0
    for n in notifiers:
        try:
            n.send_text(dcfg["subject"].format(date=date), text, f"daily-{yesterday}")
            print(f"sent summary via {n.name}")
        except Exception as e:  # noqa: BLE001
            failures += 1
            print(f"notifier {n.name} failed: {e}", file=sys.stderr)
    return 1 if failures else 0


def heartbeat_url(cfg: dict) -> str | None:
    """Optional heartbeat. Configured but unset is most likely a mistake, so warn (but still run)."""
    env = cfg.get("heartbeat", {}).get("url_env", "")
    if not env:
        return None
    url = os.environ.get(env, "")
    if not url:
        print(f"warning: [heartbeat] url_env is set but ${env} is empty; running without heartbeat",
              file=sys.stderr)
    return url or None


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
    ap.add_argument("--daily-summary", action="store_true",
                    help="report on yesterday: say so when no critical alert was sent (run once a day)")
    args = ap.parse_args()

    with open(args.config, "rb") as fh:
        cfg = tomllib.load(fh)
    products = [Product(**p) for p in cfg["products"]]
    notifiers = [NOTIFIERS[n](c) for n, c in cfg.get("notifiers", {}).items() if c.get("enabled", True)]
    hb = None if args.dry_run or args.test_notifiers or args.daily_summary else heartbeat_url(cfg)
    state_path = cfg.get("state_file", "state.json")

    if args.daily_summary:
        return daily_summary(cfg, notifiers, state_path, args.dry_run)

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
    unavailable: list[str] = []  # sources down for now (timeout, 5xx): reported, not failed
    source_failed = False
    for name, src_cfg in cfg.get("sources", {}).items():
        if not src_cfg.get("enabled", True):
            continue
        try:
            for f in SOURCES[name](products, since, src_cfg):
                key = next((k for k in [f.id, *f.aliases] if k in merged), f.id)
                merged[key].merge(f) if key in merged else merged.setdefault(key, f)
        except SourceUnavailable as e:  # down for now: not a failure, re-scanned next run
            unavailable.append(f"{name}: {e}")
            source_failed = True
            print(f"source {name} unavailable (re-scanned next run): {e}", file=sys.stderr)
        except Exception as e:  # noqa: BLE001 - one source down must not hide the others
            errors.append(f"{name}: {e}")
            source_failed = True
            print(f"source {name} failed: {e}", file=sys.stderr)

    critical = sorted((f for f in merged.values() if f.critical), key=lambda f: (-(f.score or 0), f.id))
    fresh = [f for f in critical if is_new(f, state["seen"])]
    for f in fresh:
        f.reason = why(f, state["seen"])
    if fresh and cfg.get("sources", {}).get("nvd", {}).get("enabled", True):
        enrich.nvd_details(fresh, cfg.get("sources", {}).get("nvd", {}))
    if fresh and cfg.get("enrich", {}).get("debian", {}).get("enabled", True):
        enrich.debian(fresh, products, cfg.get("enrich", {}).get("debian", {}))
    print(f"since {since:%Y-%m-%d %H:%M}Z: {len(merged)} matched, {len(critical)} critical, {len(fresh)} new")

    if args.dry_run:
        from .notifiers.base import format_item, headline
        for f in fresh:
            print("\n" + headline(f) + "\n" + format_item(f) + f"\n  sources={','.join(sorted(f.sources))}")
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
    record_run(state, now, not errors)
    save_state(state_path, state)

    msg = f"ok: {len(fresh)} new"
    if unavailable:
        msg += "; unavailable, re-scanned next run: " + "; ".join(unavailable)
    heartbeat(hb, not errors, "; ".join(errors) or msg)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
