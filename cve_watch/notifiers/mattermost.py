"""Mattermost (or Slack-compatible) incoming webhook: one message per run."""
from __future__ import annotations

from ..http import request
from .base import Notifier, format_item, secret


class Mattermost(Notifier):
    name = "mattermost"

    def send(self, findings):
        url = secret(self.cfg, "webhook_url")
        items = "\n\n".join(format_item(f, max_summary=500) for f in findings)
        payload = {"text": f"#### :rotating_light: {len(findings)} critical vulnerabilit"
                           f"{'y' if len(findings) == 1 else 'ies'}\n\n{items}"}
        for key in ("channel", "username", "icon_url"):
            if self.cfg.get(key):
                payload[key] = self.cfg[key]
        request(url, method="POST", data=payload)
