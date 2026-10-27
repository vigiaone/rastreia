"""Mastodon: one status per finding (direct message by default)."""
from __future__ import annotations

import time

from ..http import request
from .base import Notifier, format_item, secret


class Mastodon(Notifier):
    name = "mastodon"

    def send(self, findings):
        instance = self.cfg["instance"].rstrip("/")
        token = secret(self.cfg, "token")
        mention = self.cfg.get("mention", "")
        visibility = self.cfg.get("visibility", "direct")
        limit = int(self.cfg.get("max_chars", 500))
        for f in findings:
            head = f"{mention} 🚨 critical vulnerability\n\n" if mention else "🚨 critical vulnerability\n\n"
            text = head + format_item(f, max_summary=max(80, limit - len(head) - 140))
            request(f"{instance}/api/v1/statuses", method="POST",
                    data={"status": text[:limit], "visibility": visibility, "language": "en"},
                    headers={"Authorization": f"Bearer {token}", "Idempotency-Key": f"cve-watch-{f.id}"})
            time.sleep(1)

    def send_text(self, subject, text, key):
        instance = self.cfg["instance"].rstrip("/")
        mention = self.cfg.get("mention", "")
        status = f"{mention} {text}" if mention else text
        request(f"{instance}/api/v1/statuses", method="POST",
                data={"status": status[: int(self.cfg.get("max_chars", 500))],
                      "visibility": self.cfg.get("visibility", "direct")},
                headers={"Authorization": f"Bearer {secret(self.cfg, 'token')}",
                         "Idempotency-Key": f"cve-watch-{key}"})
