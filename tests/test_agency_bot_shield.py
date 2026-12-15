# -*- coding: utf-8 -*-
"""Tests for agency_bot_shield.py - standard library only."""
import contextlib
import io
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import agency_bot_shield as shield  # noqa: E402

LINE = ('20.171.44.9 - - [15/Dec/2026:10:03:00 +0300] "GET /blog HTTP/1.1" 200 120400 '
        '"-" "Mozilla/5.0 GPTBot/1.2"')


class AgencyBotShieldTests(unittest.TestCase):
    def test_parse_line(self):
        record = shield.parse_line(LINE)
        self.assertEqual(record["ip"], "20.171.44.9")
        self.assertEqual(record["bytes"], 120400)
        self.assertEqual(record["status"], "200")

    def test_parse_dash_bytes_and_garbage(self):
        line = ('1.2.3.4 - - [15/Dec/2026:10:03:00 +0300] "GET / HTTP/1.1" 304 - '
                '"-" "curl/8.0"')
        self.assertEqual(shield.parse_line(line)["bytes"], 0)
        self.assertIsNone(shield.parse_line("not a log line"))

    def test_classify(self):
        self.assertEqual(shield.classify("Mozilla/5.0 GPTBot/1.2")[1], "training")
        self.assertEqual(shield.classify("Mozilla/5.0 ClaudeBot/1.0")[1], "training")
        self.assertEqual(shield.classify("Mozilla/5.0 Googlebot/2.1")[1], "search")
        self.assertEqual(shield.classify("curl/8.7.1")[1], "automated")
        self.assertEqual(shield.classify("Mozilla/5.0 Chrome/141.0 Safari/537")[1], "human")

    def test_cloud_ranges(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ranges.txt")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("# comment\n20.171.0.0/16\nnot-a-cidr\n")
            networks = shield.load_cloud_ranges(path)
        self.assertEqual(len(networks), 1)
        self.assertTrue(shield.is_cloud("20.171.44.9", networks))
        self.assertFalse(shield.is_cloud("203.0.113.10", networks))

    def test_analyze_totals_and_training(self):
        lines = [LINE, LINE, shield.DEMO_LINES[0]]
        data = shield.analyze(lines)
        self.assertEqual(data["totals"]["requests"], 3)
        self.assertEqual(data["training"]["requests"], 2)
        self.assertEqual(data["training"]["names"], ["GPTBot"])
        self.assertGreater(data["training"]["pct_bytes"], 50)

    def test_analyze_skips_bad_lines(self):
        data = shield.analyze(["garbage", LINE])
        self.assertEqual(data["totals"]["requests"], 1)
        self.assertEqual(data["totals"]["skipped"], 1)

    def test_analyze_cloud_classification(self):
        networks = [shield.ipaddress.ip_network("20.171.0.0/16")]
        data = shield.analyze([LINE], networks)
        self.assertTrue(data["cloud"]["configured"])
        self.assertEqual(data["cloud"]["requests"], 1)
        self.assertEqual(data["cloud"]["bytes"], 120400)

    def test_rules_generated(self):
        bots = ["GPTBot", "ClaudeBot"]
        robots = shield.robots_txt(bots)
        self.assertIn("User-agent: GPTBot", robots)
        self.assertIn("Disallow: /", robots)
        expression = shield.cloudflare_expression(bots)
        self.assertIn('http.user_agent contains "GPTBot"', expression)
        self.assertIn(" or ", expression)
        self.assertIn("return 403", shield.nginx_config(bots))

    def test_render_escapes_and_contains_rules(self):
        data = shield.analyze([LINE])
        meta = {"agency": "<script>alert(1)</script>", "client": "Acme",
                "stamp": "2026-12-15 10:00", "bandwidth_cost": 0.0, "logo_data": None}
        page = shield.render_html(data, meta)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertIn("Cloudflare WAF", page)
        self.assertIn("robots.txt", page)
        self.assertIn("<svg", page)

    def test_demo_writes_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "report.html")
            with contextlib.redirect_stdout(io.StringIO()):
                code = shield.main(["demo", "--out", out])
            self.assertEqual(code, 0)
            with open(out, encoding="utf-8") as fh:
                page = fh.read()
        self.assertIn("AI crawler bandwidth report", page)
        self.assertIn("Baran Agency", page)

    def test_missing_log_returns_2(self):
        with tempfile.TemporaryDirectory() as tmp, \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(shield.main(["analyze", os.path.join(tmp, "nope.log")]), 2)

    def test_json_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "access.log")
            with open(log, "w", encoding="utf-8") as fh:
                fh.write(LINE + "\n")
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                code = shield.main(["analyze", log, "--json"])
        self.assertEqual(code, 0)
        self.assertIn('"training"', buffer.getvalue())


if __name__ == "__main__":
    unittest.main()
