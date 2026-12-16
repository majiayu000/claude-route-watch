"""A route view distinguishes missing evidence from a measured zero."""
import unittest
from unittest.mock import patch

from claude_route_watch import analyze, main
from panels import layout, render
from views import route_view


EXPECTED = "Expected"
SECRET = "unavailable synthetic controller detail"


def screen(report):
    return "\n".join(render(layout(route_view(report), 80), colored=False))


class ConnectionEvidence(unittest.TestCase):
    def test_unavailable_snapshot_does_not_look_like_idle(self):
        reports = []
        with patch("claude_route_watch.request", side_effect=OSError(SECRET)):
            self.assertEqual(main(["--expect", EXPECTED], report_output=reports.append), 2)
        self.assertEqual(len(reports), 1)
        report = reports[0]
        self.assertIsNone(report["observed_connections"])
        self.assertIsNone(report["score"])
        for item in (report, {"score": None, "expected": EXPECTED}, dict(report, issues=[SECRET])):
            with self.subTest(legacy_count_missing="observed_connections" not in item):
                display = screen(item)
                self.assertIn("未读取到连接数据", display)
                self.assertIn("Claude 连接数未知", display)
                self.assertNotIn("没看到 Claude 连接", display)
                self.assertNotIn("Claude None", display)
                self.assertNotIn("Claude 0 条", display)
                self.assertNotIn(SECRET, display)

    def test_confirmed_zero_connections_remains_an_idle_view(self):
        report = analyze({"tun": {"enable": True}}, {"connections": []}, EXPECTED)
        display = screen(report)
        self.assertIn("没看到 Claude 连接", display)
        self.assertIn("Claude 0 条", display)
        self.assertNotIn("连接数未知", display)

    def test_observed_connections_without_routes_keep_count_but_caveat_route(self):
        report = analyze({"tun": {"enable": True}}, {"connections": [
            {"metadata": {"host": "api.anthropic.com", "process": "claude"}, "chains": []},
        ]}, EXPECTED)
        display = screen(report)
        self.assertEqual(report["observed_connections"], 1)
        self.assertIsNone(report["score"])
        self.assertIn("有连接，线路未确认", display)
        self.assertIn("Claude 1 条", display)
        self.assertNotIn("没看到 Claude 连接", display)

    def test_route_and_count_stay_visible_when_known(self):
        report = analyze({"tun": {"enable": True}}, {"connections": [
            {"metadata": {"process": "claude"}, "chains": [EXPECTED]},
        ]}, EXPECTED)
        display = screen(report)
        self.assertEqual(report["score"], 100)
        self.assertIn("Expected ✓", display)
        self.assertIn("Claude 1 条", display)
        self.assertNotIn("线路未确认", display)


if __name__ == "__main__":
    unittest.main()
