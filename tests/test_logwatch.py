"""Tests for logwatch. Run from the project root:

    python -m unittest discover -s tests -t . -v
"""

from __future__ import annotations

import sys
import unittest
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import logwatch  # noqa: E402


SAMPLE_OK = (
    "Jan  5 10:00:03 web01 sshd[8841]: Failed password for invalid user admin "
    "from 198.51.100.14 port 44122 ssh2"
)
SAMPLE_ACCEPT = (
    "Jan  5 10:00:12 web01 sshd[8846]: Accepted publickey for deploy "
    "from 10.0.1.7 port 51922 ssh2"
)


class ParseLineTests(unittest.TestCase):
    def test_parses_failed_password(self):
        event = logwatch.parse_line(SAMPLE_OK, year=2025)
        self.assertIsNotNone(event)
        assert event is not None  # for type checkers
        self.assertEqual(event.kind, "failed")
        self.assertEqual(event.ip, "198.51.100.14")
        self.assertEqual(event.user, "admin")
        self.assertEqual(event.ts, datetime(2025, 1, 5, 10, 0, 3))

    def test_parses_accepted_login(self):
        event = logwatch.parse_line(SAMPLE_ACCEPT, year=2025)
        assert event is not None
        self.assertEqual(event.kind, "accepted")
        self.assertEqual(event.ip, "10.0.1.7")
        self.assertEqual(event.user, "deploy")

    def test_ignores_unrelated_lines(self):
        noise = [
            "Jan  5 10:31:15 web01 systemd[1]: Started Daily apt download activities.",
            "Jan  5 10:03:00 web01 sshd[8850]: Connection closed by 203.0.113.99 "
            "port 61234 [preauth]",
            "this is not a log line at all",
            "",
        ]
        for line in noise:
            with self.subTest(line=line):
                self.assertIsNone(logwatch.parse_line(line, year=2025))

    def test_rejects_impossible_ip(self):
        line = (
            "Jan  5 10:00:03 web01 sshd[1]: Failed password for root "
            "from 999.1.1.1 port 22 ssh2"
        )
        self.assertIsNone(logwatch.parse_line(line, year=2025))


class DetectTests(unittest.TestCase):
    def _events(self, lines: list[str]) -> list[logwatch.Event]:
        return logwatch.parse_lines(lines, year=2025)

    def test_flags_brute_force(self):
        lines = [
            "Jan  5 10:00:01 web01 sshd[1]: Failed password for root "
            "from 198.51.100.14 port 1 ssh2",
            "Jan  5 10:00:11 web01 sshd[1]: Failed password for root "
            "from 198.51.100.14 port 2 ssh2",
            "Jan  5 10:00:21 web01 sshd[1]: Failed password for admin "
            "from 198.51.100.14 port 3 ssh2",
            "Jan  5 10:00:31 web01 sshd[1]: Failed password for admin "
            "from 198.51.100.14 port 4 ssh2",
            "Jan  5 10:00:41 web01 sshd[1]: Failed password for test "
            "from 198.51.100.14 port 5 ssh2",
        ]
        alerts = logwatch.detect(self._events(lines), threshold=5, window_seconds=600)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].ip, "198.51.100.14")
        self.assertEqual(alerts[0].count, 5)
        self.assertEqual(alerts[0].users, ("admin", "root", "test"))
        self.assertEqual(alerts[0].duration_seconds, 40)
        self.assertFalse(alerts[0].succeeded_after)

    def test_no_alert_below_threshold(self):
        lines = [
            "Jan  5 10:00:01 web01 sshd[1]: Failed password for root "
            "from 203.0.113.99 port 1 ssh2",
            "Jan  5 10:00:05 web01 sshd[1]: Failed password for root "
            "from 203.0.113.99 port 2 ssh2",
        ]
        self.assertEqual(logwatch.detect(self._events(lines), threshold=5), [])

    def test_slow_attempts_do_not_trigger(self):
        # 5 failures, one every 10 minutes — outside a 600s window.
        lines = [
            f"Jan  5 10:{minute:02d}:00 web01 sshd[1]: Failed password for root "
            f"from 203.0.113.99 port {minute} ssh2"
            for minute in range(0, 50, 10)
        ]
        alerts = logwatch.detect(self._events(lines), threshold=5, window_seconds=600)
        self.assertEqual(alerts, [])

    def test_flags_success_after_failures(self):
        lines = [
            "Jan  5 10:20:01 web01 sshd[1]: Failed password for root "
            "from 192.0.2.44 port 1 ssh2",
            "Jan  5 10:20:31 web01 sshd[1]: Failed password for root "
            "from 192.0.2.44 port 2 ssh2",
            "Jan  5 10:21:01 web01 sshd[1]: Failed password for root "
            "from 192.0.2.44 port 3 ssh2",
            "Jan  5 10:22:41 web01 sshd[1]: Accepted password for root "
            "from 192.0.2.44 port 4 ssh2",
        ]
        alerts = logwatch.detect(self._events(lines), threshold=3, window_seconds=600)
        self.assertEqual(len(alerts), 1)
        self.assertTrue(alerts[0].succeeded_after)

    def test_collapses_one_attack_into_one_alert(self):
        # 100 attempts in 90 seconds must not produce 96 overlapping alerts.
        lines = [
            f"Jan  5 10:00:{second:02d} web01 sshd[1]: Failed password for root "
            f"from 198.51.100.14 port {second} ssh2"
            for second in range(60)
        ]
        alerts = logwatch.detect(self._events(lines), threshold=5, window_seconds=600)
        self.assertEqual(len(alerts), 1)

    def test_separate_ips_get_separate_alerts(self):
        lines = [
            f"Jan  5 10:00:0{i} web01 sshd[1]: Failed password for root "
            f"from 198.51.100.{i} port {i} ssh2"
            for i in (1, 2, 3, 4, 5)
        ]
        for i in (1, 2, 3):
            lines.append(
                f"Jan  5 10:01:0{i} web01 sshd[1]: Failed password for root "
                f"from 198.51.100.9 port {i} ssh2"
            )
        alerts = logwatch.detect(self._events(lines), threshold=3, window_seconds=600)
        self.assertEqual({a.ip for a in alerts}, {"198.51.100.9"})

    def test_rejects_bad_parameters(self):
        with self.assertRaises(ValueError):
            logwatch.detect([], threshold=0)
        with self.assertRaises(ValueError):
            logwatch.detect([], threshold=3, window_seconds=0)


class ReportTests(unittest.TestCase):
    def setUp(self):
        sample = Path(__file__).resolve().parents[1] / "samples" / "auth.log"
        self.lines = sample.read_text(encoding="utf-8").splitlines()
        self.events = logwatch.parse_lines(self.lines, year=2025)

    def test_sample_log_is_parsed(self):
        self.assertGreater(len(self.events), 10)
        kinds = {e.kind for e in self.events}
        self.assertEqual(kinds, {"failed", "accepted"})

    def test_report_counts_and_render(self):
        alerts = logwatch.detect(self.events, threshold=3, window_seconds=600)
        report = logwatch.build_report(self.events, alerts, 3, 600, "samples/auth.log")
        markdown = logwatch.render_markdown(report)

        self.assertEqual(len(alerts), 3)
        self.assertEqual(report["totals"]["alerts"], len(alerts))
        self.assertEqual(report["totals"]["compromised_suspects"], 1)
        self.assertIn("198.51.100.14", markdown)
        self.assertIn("# Auth log incident report", markdown)
        self.assertIn("Recommended next steps", markdown)
        self.assertIn("login succeeded afterwards", markdown)
        self.assertTrue(markdown.endswith("\n"))

    def test_empty_report_is_honest(self):
        report = logwatch.build_report([], [], 5, 600, "empty.log")
        markdown = logwatch.render_markdown(report)
        self.assertIn("No IP crossed the threshold", markdown)
        self.assertNotIn("Recommended next steps", markdown)


if __name__ == "__main__":
    unittest.main(verbosity=2)
