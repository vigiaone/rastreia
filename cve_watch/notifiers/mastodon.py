"""Mastodon: one status per finding (direct message by default)."""
from __future__ import annotations

import time

from ..http import request
from .base import Notifier, format_item, format_markdown, headline, secret


class Mastodon(Notifier):
    name = "mastodon"

    def send(self, findings):
        instance = self.cfg["instance"].rstrip("/")
        token = secret(self.cfg, "token")
        mention = self.cfg.get("mention", "")
        visibility = self.cfg.get("visibility", "direct")
        limit = int(self.cfg.get("max_chars", 500))
        markdown = bool(self.cfg.get("markdown", False))
        for f in findings:
            if markdown:
                head = f"{mention}\n\n" if mention else ""
                text = head + format_markdown(f, max_len=limit - len(head))
            else:
                head = f"{mention} {headline(f)}\n\n" if mention else f"{headline(f)}\n\n"
                text = head + format_item(f, max_summary=limit, max_len=limit - len(head))
            data = {"status": text[:limit], "visibility": visibility, "language": "en"}
            if markdown:
                data["content_type"] = "text/markdown"
            request(f"{instance}/api/v1/statuses", method="POST", data=data,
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
