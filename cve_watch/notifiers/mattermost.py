"""Mattermost (or Slack-compatible) incoming webhook: one message per run."""
from __future__ import annotations

import re

from ..http import request
from .base import Notifier, format_item, secret

MD = re.compile(r"([\\`*_{}\[\]()#+!|>~-])")


def escape(text: str) -> str:
    """Escape Markdown so third-party text can't inject links, images or formatting.
    Bare URL lines (our own advisory links) are kept so they stay clickable."""
    return "\n".join(line if re.fullmatch(r"https://\S+", line) else MD.sub(r"\\\1", line)
                     for line in text.split("\n"))


class Mattermost(Notifier):
    name = "mattermost"

    def send(self, findings):
        url = secret(self.cfg, "webhook_url")
        items = "\n\n".join(escape(format_item(f, max_summary=500)) for f in findings)
        payload = {"text": f"#### :rotating_light: {len(findings)} critical vulnerabilit"
                           f"{'y' if len(findings) == 1 else 'ies'}\n\n{items}"}
        for key in ("channel", "username", "icon_url"):
            if self.cfg.get(key):
                payload[key] = self.cfg[key]
        request(url, method="POST", data=payload)

    def send_text(self, subject, text, key):
        payload = {"text": text}
        for k in ("channel", "username", "icon_url"):
            if self.cfg.get(k):
                payload[k] = self.cfg[k]
        request(secret(self.cfg, "webhook_url"), method="POST", data=payload)
