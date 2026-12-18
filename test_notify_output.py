"""The CLI's route stdout remains JSON even when its optional notifier fails."""
import contextlib
import io
import json
import unittest
from unittest.mock import patch

from claude_route_watch import main


EXPECTED = "Expected node"
SECRET = "synthetic notifier exception detail"


class NotificationOutput(unittest.TestCase):
    def run_cli(self, side_effect=None, watch=False):
        stdout, stderr = io.StringIO(), io.StringIO()
        tick = [0]

        def runtime(endpoint, *args):
            if endpoint == "/configs":
                return {"tun": {"enable": True}}
            node = EXPECTED if watch and tick[0] else "Other node"
            return {"connections": [{"metadata": {"process": "claude"}, "chains": [node]}]}

        def sleep(seconds):
            tick[0] += seconds

        args = ["--expect", EXPECTED, "--notify"]
        if watch:
            args += ["--watch", "--interval", "1", "--duration", "1"]
        with (contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr),
              patch("claude_route_watch.request", side_effect=runtime),
              patch("claude_route_watch.notify", side_effect=side_effect) as notify,
              patch("claude_route_watch.time.monotonic", side_effect=lambda: tick[0]),
              patch("claude_route_watch.time.sleep", side_effect=sleep),
              patch("claude_route_watch.collect_reputation") as probe):
            code = main(args)
        probe.assert_not_called()
        return code, stdout.getvalue(), stderr.getvalue(), notify.call_count

    def test_failed_notification_emits_only_json_to_stdout(self):
        code, stdout, stderr, calls = self.run_cli(side_effect=OSError(SECRET))
        self.assertEqual((code, calls), (1, 1))
        rows = [json.loads(line) for line in stdout.splitlines()]
        self.assertEqual([row["status"] for row in rows], ["warning"])
        self.assertEqual(stderr.splitlines(), ["Notification delivery failed; see terminal report."])
        self.assertNotIn(SECRET, stdout + stderr)

    def test_watch_warn_then_recover_keeps_valid_json_lines_on_failure(self):
        code, stdout, stderr, calls = self.run_cli(side_effect=OSError(SECRET), watch=True)
        self.assertEqual((code, calls), (0, 2))
        rows = [json.loads(line) for line in stdout.splitlines()]
        self.assertEqual([row["status"] for row in rows], ["warning", "observed_ok"])
        self.assertEqual(stderr.splitlines(), ["Notification delivery failed; see terminal report."] * 2)
        self.assertNotIn(SECRET, stdout + stderr)

    def test_successful_notification_leaves_stderr_empty(self):
        code, stdout, stderr, calls = self.run_cli()
        self.assertEqual((code, calls, stderr), (1, 1, ""))
        self.assertEqual(json.loads(stdout)["status"], "warning")


if __name__ == "__main__":
    unittest.main()
