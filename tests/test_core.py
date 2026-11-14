import sys
import tomllib
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cve_watch.__main__ import (DAILY_DEFAULTS, day_report, heartbeat_url, is_new, parse_since,  # noqa: E402
                                record_run, summary_text)
from cve_watch.model import Finding, Product  # noqa: E402
from cve_watch.notifiers import NOTIFIERS  # noqa: E402
from cve_watch.notifiers.base import fix_line, format_item, format_markdown, headline, label  # noqa: E402
from cve_watch.sources import nvd  # noqa: E402


class ProductTest(unittest.TestCase):
    def test_include_exclude(self):
        p = Product(name="x", include=["harvester"], exclude=["farm"])
        self.assertTrue(p.accepts("SUSE Harvester HCI flaw"))
        self.assertFalse(p.accepts("Harvester farm machine"))
        self.assertFalse(p.accepts("unrelated"))

    def test_example_config_loads(self):
        cfg = tomllib.loads((ROOT / "config.example.toml").read_text())
        products = [Product(**p) for p in cfg["products"]]
        self.assertTrue(products)
        self.assertEqual(set(cfg["notifiers"]) - set(NOTIFIERS), set())


class HeartbeatTest(unittest.TestCase):
    def test_optional(self):
        self.assertIsNone(heartbeat_url({}))
        self.assertIsNone(heartbeat_url({"heartbeat": {"url_env": "CVEWATCH_TEST_UNSET_VAR"}}))

    def test_present(self):
        import os
        os.environ["CVEWATCH_TEST_HB"] = "http://kuma/api/push/x"
        self.assertEqual(heartbeat_url({"heartbeat": {"url_env": "CVEWATCH_TEST_HB"}}), "http://kuma/api/push/x")


class DailySummaryTest(unittest.TestCase):
    def setUp(self):
        self.start = datetime(2026, 10, 26, 4, tzinfo=timezone.utc)  # 00:00 at UTC-4
        self.end = self.start + timedelta(days=1)

    def state(self, runs, seen=()):
        return {"runs": [{"at": (self.start + timedelta(hours=h)).isoformat(), "ok": ok} for h, ok in runs],
                "seen": {f"CVE-{h}": {"at": (self.start + timedelta(hours=h)).isoformat()} for h in seen}}

    def text(self, state):
        return summary_text(day_report(state, self.start, self.end), "2026-10-26", DAILY_DEFAULTS)

    def test_ok(self):
        self.assertIn("No critical", self.text(self.state([(1, True), (7, True), (25, False)])))

    def test_alerts_sent(self):
        self.assertIsNone(self.text(self.state([(1, True)], seen=[3])))

    def test_alert_outside_day(self):
        self.assertIn("No critical", self.text(self.state([(1, True)], seen=[-2, 24])))

    def test_failed_run(self):
        self.assertIn("1 of 2 checks failed", self.text(self.state([(1, True), (7, False)])))

    def test_no_runs(self):
        self.assertIn("did not run", self.text(self.state([(-1, True)])))

    def test_record_run_prunes(self):
        now = datetime(2026, 10, 27, tzinfo=timezone.utc)
        st = {"runs": [{"at": (now - timedelta(days=20)).isoformat(), "ok": True}]}
        record_run(st, now, False)
        self.assertEqual(st["runs"], [{"at": now.isoformat(timespec="seconds"), "ok": False}])


class FindingTest(unittest.TestCase):
    def test_critical(self):
        self.assertTrue(Finding("CVE-1", "p", "s", score=9.0).critical)
        self.assertTrue(Finding("CVE-1", "p", "s", kev=True).critical)
        self.assertTrue(Finding("CVE-1", "p", "s", severity="critical").critical)
        self.assertFalse(Finding("CVE-1", "p", "s", score=8.9).critical)

    def test_merge(self):
        old = datetime(2026, 1, 1, tzinfo=timezone.utc)
        a = Finding("CVE-1", "p", "short", score=7.5, fixed=["1.0"], urls=["u1"])
        b = Finding("CVE-1", "p", "a longer summary", score=9.8, kev=True, fixed=["1.0", "2.0"],
                    urls=["u2"], published=old)
        a.merge(b)
        self.assertEqual((a.score, a.kev, a.summary), (9.8, True, "a longer summary"))
        self.assertEqual(a.fixed, ["1.0", "2.0"])
        self.assertEqual(a.urls, ["u1", "u2"])
        self.assertEqual(a.published, old)

    def test_is_new(self):
        f = Finding("CVE-1", "p", "s", score=9.5)
        self.assertTrue(is_new(f, {}))
        self.assertFalse(is_new(f, {"CVE-1": {"kev": False, "critical": True}}))
        f.kev = True
        self.assertTrue(is_new(f, {"CVE-1": {"kev": False, "critical": True}}))


class FormatTest(unittest.TestCase):
    def test_label(self):
        self.assertEqual(label(Finding("CVE-1", "p", "s", score=9.1)), "CVSS 9.1")
        self.assertIn("vendor rates it CRITICAL", label(Finding("CVE-1", "p", "s", score=7.8, severity="CRITICAL")))
        self.assertIn("KEV", label(Finding("CVE-1", "p", "s", kev=True)))

    def test_fix_line(self):
        self.assertEqual(fix_line(Finding("CVE-1", "p", "s")), "fix: unknown, check the advisory")
        self.assertEqual(fix_line(Finding("CVE-1", "p", "s", unfixed=True)), "fix: no upstream fix yet")
        f = Finding("CVE-1", "p", "s", fixed=["2.2.7"], debian=["trixie not yet"])
        self.assertEqual(fix_line(f), "fix: upstream 2.2.7 · debian trixie not yet")

    def test_item(self):
        pub = datetime.now(timezone.utc) - timedelta(days=30)
        text = format_item(Finding("CVE-1", "Rancher", "x" * 500, score=9.6, published=pub,
                                   urls=["https://example.org/a"]))
        lines = text.splitlines()
        self.assertEqual(lines[0], "Rancher: CVE-1 (CVSS 9.6)")
        self.assertLessEqual(len(lines[1]), 280)
        self.assertTrue(lines[2].endswith("30 days ago"))
        self.assertEqual(lines[-1], "https://example.org/a")

    def test_item_fits_with_link(self):
        f = Finding("CVE-2026-46300", "Linux kernel", "x" * 600, score=7.8, kev=True,
                    published=datetime.now(timezone.utc) - timedelta(days=158),
                    kev_added=datetime.now(timezone.utc), fixed=["6.12.95"],
                    urls=["https://nvd.nist.gov/vuln/detail/CVE-2026-46300"])
        text = format_item(f, max_summary=500, max_len=440)
        self.assertLessEqual(len(text), 440)
        self.assertTrue(text.endswith("https://nvd.nist.gov/vuln/detail/CVE-2026-46300"))
        self.assertIn("fix: upstream 6.12.95", text)

    def test_headline(self):
        now = datetime.now(timezone.utc)
        self.assertIn("just added to CISA KEV", headline(Finding("CVE-1", "p", "s", kev=True,
                      published=now - timedelta(days=158), kev_added=now)))
        self.assertEqual(headline(Finding("CVE-1", "p", "s", score=9.8, published=now)), "🚨 critical vulnerability")
        self.assertIn("recently updated", headline(Finding("CVE-1", "p", "s", score=9.8,
                      published=now - timedelta(days=60), updated=now)))
        self.assertIn("update, now exploited", headline(Finding("CVE-1", "p", "s", kev=True, reason="kev")))
        self.assertIn("update, now rated critical", headline(Finding("CVE-1", "p", "s", score=9.1, reason="critical")))

    def test_markdown(self):
        now = datetime.now(timezone.utc)
        f = Finding("CVE-1", "Linux kernel", "a *b* [c](http://x) # d " + "x" * 1600, score=7.8, kev=True,
                    published=now - timedelta(days=158), updated=now - timedelta(days=2), kev_added=now,
                    unfixed=True, urls=["https://nvd.nist.gov/vuln/detail/CVE-1"])
        text = format_markdown(f, max_len=1180)
        self.assertLessEqual(len(text), 1180)
        self.assertTrue(text.startswith("## Event\n\n🚨 old vulnerability\n\nLinux kernel · just added to CISA KEV"))
        self.assertIn("## DESC\n\na", text)
        self.assertIn("## IDs\n\n- CVE-1\n- CVSS 7.8\n- CISA KEV (exploited in the wild)\n", text)
        self.assertIn("## timeline\n\n- published", text)
        self.assertIn("## status\n\n- no upstream fix yet", text)
        self.assertTrue(text.endswith("## ref\n\n- https://nvd.nist.gov/vuln/detail/CVE-1"))
        self.assertIn(r"\*b\*", text)
        self.assertNotIn("[c](", text)

    def test_updated_in_date_line(self):
        now = datetime.now(timezone.utc)
        text = format_item(Finding("CVE-1", "p", "s", score=9.8, published=now - timedelta(days=60), updated=now))
        self.assertIn("updated", text)
        text = format_item(Finding("CVE-1", "p", "s", score=9.8, published=now, updated=now))
        self.assertNotIn("updated", text)


class SafetyTest(unittest.TestCase):
    def test_mentions_defanged(self):
        text = format_item(Finding("CVE-1", "p", "ping @admin and @channel", score=9.9))
        self.assertNotIn("@admin", text)
        self.assertNotIn("@channel", text)

    def test_fix_versions_defanged(self):
        f = Finding("CVE-1", "p", "s", score=9.9, fixed=["1.2 @admin"], urls=["https://x"])
        self.assertNotIn("@admin", format_item(f))
        self.assertNotIn("@admin", format_markdown(f, max_len=1000))

    def test_mattermost_escape(self):
        from cve_watch.notifiers.mattermost import escape
        self.assertEqual(escape("[x](http://evil)"), r"\[x\]\(http://evil\)")

    def test_url_redacted(self):
        from cve_watch.http import where
        self.assertEqual(where("https://chat.example/hooks/SECRET?x=1"), "https://chat.example")


class NvdTest(unittest.TestCase):
    CVE = {"configurations": [{"nodes": [{"cpeMatch": [
        {"vulnerable": False, "criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"},
        {"vulnerable": True, "criteria": "cpe:2.3:a:qemu:qemu:*:*:*:*:*:*:*:*", "versionEndExcluding": "9.1.2"},
    ]}]}]}

    def test_platform_only_is_ignored(self):
        self.assertFalse(nvd._vulnerable(self.CVE, "cpe:2.3:o:linux:linux_kernel"))
        self.assertTrue(nvd._vulnerable(self.CVE, "cpe:2.3:a:qemu:qemu"))

    def test_fixed_in(self):
        self.assertEqual(nvd._fixed_in(self.CVE, "cpe:2.3:a:qemu:qemu"), ["9.1.2"])

    def test_since(self):
        self.assertEqual(parse_since("12h"), timedelta(hours=12))
        self.assertEqual(parse_since("30d"), timedelta(days=30))


if __name__ == "__main__":
    unittest.main()


class UnavailableTest(unittest.TestCase):
    """A source down for now (429/5xx, network) is SourceUnavailable; our own mistakes are not."""

    def _serve(self, code):
        import http.server
        import threading

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                self.send_response(code)
                self.end_headers()

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        return f"http://127.0.0.1:{srv.server_port}/"

    def test_classes(self):
        from unittest import mock

        from cve_watch import http as h
        with mock.patch.object(h.time, "sleep"):
            with self.assertRaises(h.SourceUnavailable):
                h.request(self._serve(503))
            with self.assertRaises(RuntimeError) as cm:
                h.request(self._serve(404))
            self.assertNotIsInstance(cm.exception, h.SourceUnavailable)
            with self.assertRaises(h.SourceUnavailable):  # nothing listens there
                h.request("http://127.0.0.1:9/", retries=1)
