"""E-mail over SMTP (STARTTLS on 587 or implicit TLS on 465): one message per run."""
from __future__ import annotations

import smtplib
import ssl
from email.message import EmailMessage

from .base import Notifier, format_item, secret


class Email(Notifier):
    name = "email"

    def send(self, findings):
        c = self.cfg
        msg = EmailMessage()
        msg["From"] = c["from"]
        msg["To"] = ", ".join(c["to"])
        ids = ", ".join(f.id for f in findings[:3]) + (" …" if len(findings) > 3 else "")
        msg["Subject"] = f"{c.get('subject_prefix', '[cve-watch]')} {len(findings)} critical: {ids}"
        msg.set_content("\n\n".join(format_item(f, max_summary=1000) for f in findings) + "\n")
        host, port = c["host"], int(c.get("port", 587))
        ctx = ssl.create_default_context()
        smtp = smtplib.SMTP_SSL(host, port, context=ctx, timeout=30) if port == 465 \
            else smtplib.SMTP(host, port, timeout=30)
        with smtp:
            if port != 465 and c.get("starttls", True):
                smtp.starttls(context=ctx)
            if c.get("username"):
                smtp.login(c["username"], secret(c, "password"))
            smtp.send_message(msg)
