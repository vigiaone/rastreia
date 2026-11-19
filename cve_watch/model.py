"""Shared data types."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class Product:
    """A product to watch, fully defined in config.toml."""
    name: str
    cpes: list[str] = field(default_factory=list)          # NVD virtualMatchString prefixes
    keywords: list[str] = field(default_factory=list)      # NVD keywordSearch phrases
    github_repos: list[str] = field(default_factory=list)  # owner/repo with security advisories
    kev: list[str] = field(default_factory=list)           # regexes on "vendor product" in CISA KEV
    include: list[str] = field(default_factory=list)       # regexes; if set, description must match one
    exclude: list[str] = field(default_factory=list)       # regexes; description matching any is dropped
    debian_packages: list[str] = field(default_factory=list)  # source packages in the Debian security tracker
    cna: list[str] = field(default_factory=list)  # NVD sourceIdentifier: only the Go panel's pending list uses it

    def accepts(self, text: str) -> bool:
        if self.include and not any(re.search(p, text, re.I) for p in self.include):
            return False
        return not any(re.search(p, text, re.I) for p in self.exclude)


@dataclass
class Finding:
    id: str                      # CVE id when known, otherwise GHSA id
    product: str
    summary: str
    score: float | None = None
    severity: str = ""
    kev: bool = False
    urls: list[str] = field(default_factory=list)
    aliases: set[str] = field(default_factory=set)
    sources: set[str] = field(default_factory=set)
    fixed: list[str] = field(default_factory=list)  # versions that fix it, e.g. "2.14.2" or "trixie 6.12.95-1"
    unfixed: bool = False                           # a source says at least one affected line has no fix yet
    debian: list[str] = field(default_factory=list) # Debian tracker status per release, e.g. "trixie 6.12.95-1"
    published: datetime | None = None               # first publication (NVD or advisory)
    kev_added: datetime | None = None               # date it entered the CISA KEV catalog
    updated: datetime | None = None                 # last change upstream (NVD lastModified, advisory updated_at)
    reason: str = ""                                # why it is being sent: "new", "kev" or "critical"

    @property
    def critical(self) -> bool:
        return self.kev or (self.score or 0) >= 9.0 or self.severity.upper() == "CRITICAL"

    def merge(self, other: "Finding") -> None:
        if (other.score or 0) > (self.score or 0):
            self.score = other.score
        if other.severity.upper() == "CRITICAL":
            self.severity = "CRITICAL"
        self.kev = self.kev or other.kev
        if len(other.summary) > len(self.summary):
            self.summary = other.summary
        for u in other.urls:
            if u not in self.urls:
                self.urls.append(u)
        for v in other.fixed:
            if v not in self.fixed:
                self.fixed.append(v)
        self.unfixed = self.unfixed or other.unfixed
        dates = [d for d in (self.published, other.published) if d]
        self.published = min(dates) if dates else None
        self.kev_added = self.kev_added or other.kev_added
        dates = [d for d in (self.updated, other.updated) if d]
        self.updated = max(dates) if dates else None
        self.aliases |= other.aliases
        self.sources |= other.sources
