"""Notifier interface and shared message formatting."""
from __future__ import annotations

import os
import re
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


OLD_DAYS = 30  # published longer ago than this = "old" in the headline


def headline_parts(f: Finding) -> tuple[str, str]:
    """(kind, why): why an alert fires now, so an old CVE does not look like a stale or repeated alert."""
    now = datetime.now(timezone.utc)
    if f.reason == "kev":
        return "update", "now exploited in the wild (added to CISA KEV)"
    if f.reason == "critical":
        return "update", "now rated critical"
    if f.published and (now - f.published).days > OLD_DAYS:
        if f.kev_added and (now - f.kev_added).days <= 7:
            return "old vulnerability", "just added to CISA KEV (exploited in the wild)"
        return "old vulnerability", "recently updated to critical"
    return "critical vulnerability", ""


def headline(f: Finding) -> str:
    kind, reason = headline_parts(f)
    return f"🚨 {kind}, {reason}" if reason else f"🚨 {kind}"


def format_item(f: Finding, max_summary: int = 280, max_len: int | None = None) -> str:
    """max_len caps the whole item; the summary shrinks so the date, fix and link always fit."""
    title = defang(f"{f.product}: {f.id} ({label(f)})")
    tail = [x for x in (date_line(f), defang(fix_line(f)), f.urls[0] if f.urls else "") if x]
    if max_len is not None:
        max_summary = min(max_summary, max_len - len(title) - sum(len(x) + 1 for x in tail) - 1)
    summary = defang(f.summary.strip().replace("\r", "").split("\n")[0])
    if len(summary) > max_summary:
        summary = summary[: max(max_summary - 1, 0)].rstrip() + "…" if max_summary > 1 else ""
    return "\n".join(x for x in [title, summary, *tail] if x)


def md_escape(text: str) -> str:
    """Keep third-party text from turning into markdown headings, links or emphasis."""
    return re.sub(r"([\\`*_\[\]#<>|~])", r"\\\1", text)


def format_markdown(f: Finding, max_len: int) -> str:
    """Markdown alert with Event, DESC, IDs, timeline, status and ref sections (for servers that
    render text/markdown, e.g. glitch-soc). The description shrinks so everything else always fits."""
    kind, reason = headline_parts(f)
    sub = md_escape(defang(f.product)) + (f" · {reason}" if reason else "")
    ids = [f.id, *sorted(a for a in f.aliases if a != f.id)]
    ids += [b.replace("KEV: exploited in the wild", "CISA KEV (exploited in the wild)") for b in label(f).split(", ")]
    sections = ["## IDs\n\n" + "\n".join(f"- {md_escape(defang(x))}" for x in ids)]
    timeline = [x.strip() for x in date_line(f).split(" · ") if x]
    if timeline:
        sections.append("## timeline\n\n" + "\n".join(f"- {x}" for x in timeline))
    status = fix_line(f).removeprefix("fix: ").split(" · ")
    sections.append("## status\n\n" + "\n".join(f"- {md_escape(defang(x))}" for x in status))
    if f.urls:
        sections.append("## ref\n\n" + "\n".join(f"- {u}" for u in f.urls[:2]))
    head = f"## Event\n\n🚨 {kind}\n\n{sub}\n\n## DESC\n\n"
    tail = "\n\n" + "\n\n".join(sections)
    desc = md_escape(defang(f.summary.strip().replace("\r", "").split("\n")[0]))
    room = max_len - len(head) - len(tail)
    if len(desc) > room:
        desc = desc[: max(room - 1, 0)].rstrip().rstrip("\\") + "…" if room > 1 else ""
    return head + desc + tail


def ago(d: datetime) -> str:
    days = (datetime.now(timezone.utc) - d).days
    when = "today" if days <= 0 else "1 day ago" if days == 1 else f"{days} days ago"
    return f"{d:%Y-%m-%d}, {when}"


def date_line(f: Finding) -> str:
    parts = []
    if f.published:
        parts.append(f"published {ago(f.published)}")
    if f.updated and (not f.published or (f.updated - f.published).days >= 1):
        parts.append(f"updated {ago(f.updated)}")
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
