"""Notifier interface and shared message formatting."""
from __future__ import annotations

import os
from datetime import datetime, timezone

from ..model import Finding


def secret(cfg: dict, key: str) -> str:
    """Read a secret from the env var named by cfg[key + '_env'] (never from the file)."""
    env = cfg.get(f"{key}_env")
    val = os.environ.get(env, "") if env else ""
    if not val:
        raise RuntimeError(f"missing secret: set ${env or key.upper()}")
    return val


def label(f: Finding) -> str:
    bits = [f"CVSS {f.score:.1f}" if f.score else (f.severity.upper() or "no score")]
    if f.score and f.score < 9.0 and f.severity.upper() == "CRITICAL":
        bits.append("vendor rates it CRITICAL")
    if f.kev:
        bits.append("KEV: exploited in the wild")
    return ", ".join(bits)


ZWSP = "\u200b"


def defang(text: str) -> str:
    """Neutralise @mentions in third-party text so it can't notify or add recipients."""
    return text.replace("@", "@" + ZWSP)


def format_item(f: Finding, max_summary: int = 280) -> str:
    summary = defang(f.summary.strip().replace("\r", "").split("\n")[0])
    if len(summary) > max_summary:
        summary = summary[: max_summary - 1].rstrip() + "…"
    lines = [defang(f"{f.product}: {f.id} ({label(f)})"), summary, date_line(f), fix_line(f), f.urls[0] if f.urls else ""]
    return "\n".join(x for x in lines if x)


def ago(d: datetime) -> str:
    days = (datetime.now(timezone.utc) - d).days
    when = "today" if days <= 0 else "1 day ago" if days == 1 else f"{days} days ago"
    return f"{d:%Y-%m-%d}, {when}"


def date_line(f: Finding) -> str:
    parts = []
    if f.published:
        parts.append(f"published {ago(f.published)}")
    if f.kev_added:
        parts.append(f"in KEV since {ago(f.kev_added)}")
    return " · ".join(parts)


def fix_line(f: Finding, max_items: int = 5) -> str:
    parts = []
    if f.fixed:
        more = f" (+{len(f.fixed) - max_items})" if len(f.fixed) > max_items else ""
        tail = ", some lines unfixed" if f.unfixed else ""
        parts.append("upstream " + ", ".join(f.fixed[:max_items]) + more + tail)
    elif f.unfixed:
        parts.append("no upstream fix yet")
    if f.debian:
        parts.append("debian " + ", ".join(f.debian))
    return "fix: " + " · ".join(parts) if parts else "fix: unknown, check the advisory"


class Notifier:
    """Subclasses implement send(); name is the [notifiers.<name>] key in config."""
    name = "base"

    def __init__(self, cfg: dict):
        self.cfg = cfg

    def send(self, findings: list[Finding]) -> None:
        raise NotImplementedError

    def send_text(self, subject: str, text: str, key: str) -> None:
        """Send a plain message (daily summary); key makes retries idempotent where supported."""
        raise NotImplementedError
