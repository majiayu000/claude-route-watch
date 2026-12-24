"""Offline watch emission controls for changing evidence at an unchanged score."""
import unittest
from unittest.mock import patch
from claude_route_watch import main


def connection(host, endpoint="Expected", group="Group"):
    return {"metadata": {"process": "claude", "host": host},
            "chains": [endpoint, group]}


class WatchEvidence(unittest.TestCase):
    def run_watch(self, samples):
        reports = []
        samples = iter(samples)

        def runtime(path, *_):
            if path == "/configs":
                return {"tun": {"enable": True}}
            try:
                return {"connections": next(samples)}
            except StopIteration:
                raise KeyboardInterrupt

        with patch("claude_route_watch.request", side_effect=runtime), \
             patch("claude_route_watch.time.sleep"), \
             patch("claude_route_watch.notify") as notify:
            self.assertEqual(main(["--expect", "Expected", "--watch", "--notify"],
                                  report_output=reports.append), 0)
            notify.assert_not_called()
        return reports

    def test_count_and_target_changes_emit_even_with_same_score(self):
        a, b = connection("api.anthropic.com"), connection("claude.ai")
        reports = self.run_watch([[a], [a, a], [a, a], [a, b], [b, a],
                                  [connection("claude.ai", group="New group"), a]])
        self.assertEqual([r["score"] for r in reports], [100] * 4)
        self.assertEqual([r["observed_connections"] for r in reports], [1, 2, 2, 2])
        self.assertEqual(reports[2]["connections"][1]["host"], "claude.ai")
        self.assertIn("New group", reports[3]["connections"][1]["route"])

    def test_identical_snapshots_remain_suppressed(self):
        a, b = connection("api.anthropic.com"), connection("claude.ai")
        reports = self.run_watch([[a, b], [b, a], [b, a]])
        self.assertEqual(len(reports), 1)
