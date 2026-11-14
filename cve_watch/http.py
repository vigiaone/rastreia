"""Tiny JSON-over-HTTP helper (stdlib only) with retries."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request

from . import __version__

USER_AGENT = f"cve-watch/{__version__} (+https://gitlab.gutocarvalho.net/open/gcn/cve-watch)"


def where(url: str) -> str:
    """scheme://host only: webhook and push URLs carry their secret in the path."""
    u = urllib.parse.urlsplit(url)
    return f"{u.scheme}://{u.netloc}"


class SourceUnavailable(RuntimeError):
    """The other side is down for now (timeout, network, HTTP 429/5xx after every retry),
    not a mistake of ours: the check goes on, says so, and re-scans the window next time."""


def unavailable(code: int) -> bool:
    return code == 429 or code >= 500


def request(url: str, *, data: dict | None = None, headers: dict | None = None,
            method: str | None = None, timeout: int = 30, retries: int = 3,
            retry_on: tuple[int, ...] = (403, 429, 500, 502, 503, 504)) -> tuple[int, bytes]:
    body = json.dumps(data).encode() if data is not None else None
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if body is not None:
        hdrs["Content-Type"] = "application/json"
    hdrs.update(headers or {})
    last: Exception | None = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            if e.code in retry_on and attempt + 1 < retries:
                last = e
                time.sleep(6 * (attempt + 1))
                continue
            err = SourceUnavailable if unavailable(e.code) else RuntimeError
            raise err(f"HTTP {e.code} from {where(url)}") from None
        except (urllib.error.URLError, TimeoutError) as e:
            last = getattr(e, "reason", e)
            time.sleep(3 * (attempt + 1))
    raise SourceUnavailable(f"{where(url)}: {last}")


def get_json(url: str, **kw):
    return json.loads(request(url, **kw)[1])
