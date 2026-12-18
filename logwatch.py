#!/usr/bin/env python3
"""logwatch — find brute-force and password-spray patterns in SSH auth logs.

Stdlib only. Reads an auth.log (or journal output on stdin), detects repeated
authentication failures per source IP inside a sliding time window, and writes a
Markdown incident report.

Usage:
    python logwatch.py --log samples/auth.log
    python logwatch.py --log samples/auth.log --threshold 5 --window 600 \
        --json report.json --out report.md
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

__all__ = [
    "Event",
    "Alert",
    "parse_line",
    "parse_lines",
    "detect",
    "build_report",
    "render_markdown",
]

_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

# "Jan  5 10:01:02 host sshd[123]: <message>"
_LINE_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<hour>\d{2}):(?P<min>\d{2}):(?P<sec>\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^:]+):\s*(?P<msg>.*)$"
)
_IP_RE = re.compile(r"from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})(?:\s+port\s+\d+)?")
_USER_RE = re.compile(
    r"(?:for|user)\s+(?!invalid\b)(?P<user>[A-Za-z0-9._\\-]+)"
)

_FAIL_MARKERS = (
    "Failed password",
    "Failed publickey",
    "authentication failure",
    "Invalid user",
    "Connection closed by authenticating user",
)
_ACCEPT_MARKERS = ("Accepted password", "Accepted publickey", "session opened for user")


@dataclass(frozen=True)
class Event:
    """A single auth-log line we care about."""

    ts: datetime
    kind: str  # "failed" | "accepted"
    user: str
    ip: str
    raw: str = field(repr=False, compare=False, default="")


@dataclass(frozen=True)
class Alert:
    """A burst of failures from one source IP."""

    ip: str
    count: int
    first_seen: datetime
    last_seen: datetime
    users: tuple[str, ...]
    succeeded_after: bool = False

    @property
    def duration_seconds(self) -> int:
        return int((self.last_seen - self.first_seen).total_seconds())


def parse_line(line: str, year: int | None = None) -> Event | None:
    """Parse one syslog line into an Event, or return None if it is noise."""
    match = _LINE_RE.match(line.rstrip("\n"))
    if not match:
        return None

    parts = match.groupdict()
    try:
        ts = datetime(
            year or datetime.now().year,
            _MONTHS[parts["month"]],
            int(parts["day"]),
            int(parts["hour"]),
            int(parts["min"]),
            int(parts["sec"]),
        )
    except (KeyError, ValueError):
        return None

    msg = parts["msg"]
    lower = msg.lower()
    if any(marker.lower() in lower for marker in _FAIL_MARKERS):
        kind = "failed"
    elif any(marker.lower() in lower for marker in _ACCEPT_MARKERS):
        kind = "accepted"
    else:
        return None

    ip_match = _IP_RE.search(msg)
    if not ip_match:
        return None
    ip = ip_match.group("ip")
    if not _is_ipv4(ip):
        return None

    user_match = _USER_RE.search(msg)
    user = user_match.group("user") if user_match else "unknown"

    return Event(ts=ts, kind=kind, user=user, ip=ip, raw=line.rstrip("\n"))


def _is_ipv4(value: str) -> bool:
    octets = value.split(".")
    return len(octets) == 4 and all(o.isdigit() and 0 <= int(o) <= 255 for o in octets)


def parse_lines(lines: list[str], year: int | None = None) -> list[Event]:
    """Parse many lines, dropping anything unrecognised. Result is time-sorted."""
    events = [event for line in lines if (event := parse_line(line, year))]
    events.sort(key=lambda e: e.ts)
    return events


def detect(
    events: list[Event],
    threshold: int = 5,
    window_seconds: int = 600,
) -> list[Alert]:
    """Return one Alert per IP for its worst burst of failures.

    A burst is `threshold` or more failures that all fall inside
    `window_seconds` of each other. After an alert the IP is muted for one
    window, so a 500-attempt attack produces one line, not ninety-six — alert
    fatigue is what makes people stop reading alerts.
    """
    if threshold < 1:
        raise ValueError("threshold must be >= 1")
    if window_seconds < 1:
        raise ValueError("window_seconds must be >= 1")

    failures: dict[str, list[Event]] = defaultdict(list)
    successes: dict[str, list[datetime]] = defaultdict(list)
    for event in sorted(events, key=lambda e: e.ts):
        if event.kind == "failed":
            failures[event.ip].append(event)
        else:
            successes[event.ip].append(event.ts)

    window = timedelta(seconds=window_seconds)
    alerts: list[Alert] = []

    for ip, events_for_ip in failures.items():
        bucket: deque[Event] = deque()
        muted_until: datetime | None = None
        best: Alert | None = None

        for event in events_for_ip:
            if muted_until is not None and event.ts <= muted_until:
                continue

            bucket.append(event)
            while bucket and event.ts - bucket[0].ts > window:
                bucket.popleft()
            if len(bucket) < threshold:
                continue

            burst = list(bucket)
            bucket.clear()
            muted_until = burst[-1].ts + window
            candidate = Alert(
                ip=ip,
                count=len(burst),
                first_seen=burst[0].ts,
                last_seen=burst[-1].ts,
                users=tuple(sorted({e.user for e in burst})),
                succeeded_after=any(ts > burst[-1].ts for ts in successes.get(ip, [])),
            )
            if best is None or candidate.count > best.count:
                best = candidate

        if best:
            alerts.append(best)

    alerts.sort(key=lambda a: (-a.count, a.first_seen))
    return alerts


def build_report(
    events: list[Event],
    alerts: list[Alert],
    threshold: int,
    window_seconds: int,
    source: str,
) -> dict:
    """Aggregate everything the Markdown renderer needs."""
    failed = [e for e in events if e.kind == "failed"]
    accepted = [e for e in events if e.kind == "accepted"]
    top_ips = Counter(e.ip for e in failed).most_common(5)
    top_users = Counter(e.user for e in failed).most_common(5)

    return {
        "source": source,
        "params": {"threshold": threshold, "window_seconds": window_seconds},
        "totals": {
            "lines_parsed": len(events),
            "failed": len(failed),
            "accepted": len(accepted),
            "unique_ips": len({e.ip for e in failed}),
            "alerts": len(alerts),
            "compromised_suspects": sum(1 for a in alerts if a.succeeded_after),
        },
        "first_event": events[0].ts.isoformat(sep=" ") if events else None,
        "last_event": events[-1].ts.isoformat(sep=" ") if events else None,
        "top_ips": [{"ip": ip, "failures": count} for ip, count in top_ips],
        "top_users": [{"user": user, "attempts": count} for user, count in top_users],
        "alerts": [asdict(a) | {"first_seen": a.first_seen.isoformat(sep=" "),
                                "last_seen": a.last_seen.isoformat(sep=" "),
                                "duration_seconds": a.duration_seconds}
                   for a in alerts],
    }


def render_markdown(report: dict) -> str:
    """Turn a report dict into a readable incident summary."""
    totals = report["totals"]
    params = report["params"]
    lines: list[str] = [
        "# Auth log incident report",
        "",
        f"**Source:** `{report['source']}`  ",
        f"**Window:** {report['first_event']} → {report['last_event']}  ",
        f"**Rule:** {params['threshold']} failures per IP "
        f"within {params['window_seconds']}s",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Relevant log lines | {totals['lines_parsed']} |",
        f"| Failed attempts | {totals['failed']} |",
        f"| Successful logins | {totals['accepted']} |",
        f"| Unique attacking IPs | {totals['unique_ips']} |",
        f"| Alerts raised | {totals['alerts']} |",
        f"| Success after failures (possible compromise) | {totals['compromised_suspects']} |",
        "",
    ]

    if report["alerts"]:
        lines += ["## Alerts", ""]
        for index, alert in enumerate(report["alerts"], start=1):
            flag = " ⚠️ login succeeded afterwards" if alert["succeeded_after"] else ""
            lines += [
                f"### {index}. `{alert['ip']}` — {alert['count']} failures{flag}",
                "",
                f"- First attempt: {alert['first_seen']}",
                f"- Last attempt: {alert['last_seen']}",
                f"- Duration: {alert['duration_seconds']}s",
                f"- Usernames tried: {', '.join(alert['users'])}",
                "",
            ]
    else:
        lines += ["## Alerts", "", "No IP crossed the threshold. Nothing to action.", ""]

    if report["top_ips"]:
        lines += ["## Top source IPs", "", "| IP | Failures |", "| --- | --- |"]
        lines += [f"| `{row['ip']}` | {row['failures']} |" for row in report["top_ips"]]
        lines.append("")

    if report["top_users"]:
        lines += ["## Most targeted usernames", "", "| Username | Attempts |",
                  "| --- | --- |"]
        lines += [f"| `{row['user']}` | {row['attempts']} |" for row in report["top_users"]]
        lines.append("")

    if totals["compromised_suspects"]:
        lines += [
            "## Recommended next steps",
            "",
            "1. Treat every flagged IP as hostile: block at the firewall, no exceptions.",
            "2. Rotate credentials for accounts with a success **after** failures.",
            "3. Check `last -i` and `sudo` history for those accounts.",
            "4. Disable password auth for SSH; keys only.",
            "5. Add fail2ban or an equivalent rate limit on the SSH port.",
            "",
        ]

    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Detect brute-force and password-spray patterns in SSH auth logs."
    )
    parser.add_argument("--log", required=True, help="auth.log path, or '-' for stdin")
    parser.add_argument("--threshold", type=int, default=5,
                        help="failures per IP to trigger an alert (default: 5)")
    parser.add_argument("--window", type=int, default=600,
                        help="sliding window in seconds (default: 600)")
    parser.add_argument("--year", type=int, default=None,
                        help="year to attach to syslog timestamps (they have no year)")
    parser.add_argument("--json", dest="json_path", default=None,
                        help="also write the raw report as JSON")
    parser.add_argument("--out", default=None, help="write Markdown here instead of stdout")
    args = parser.parse_args(argv)

    if args.log == "-":
        text = sys.stdin.read()
        source = "<stdin>"
    else:
        path = Path(args.log)
        if not path.is_file():
            parser.error(f"no such log file: {path}")
        text = path.read_text(encoding="utf-8", errors="replace")
        source = str(path)

    events = parse_lines(text.splitlines(), year=args.year)
    if not events:
        print("No relevant auth events found — check the file and the --year flag.",
              file=sys.stderr)
        return 2

    alerts = detect(events, threshold=args.threshold, window_seconds=args.window)
    report = build_report(events, alerts, args.threshold, args.window, source)
    markdown = render_markdown(report)

    if args.json_path:
        Path(args.json_path).write_text(
            json.dumps(report, indent=2, default=str), encoding="utf-8"
        )
    if args.out:
        Path(args.out).write_text(markdown, encoding="utf-8")
        print(f"Wrote {args.out} ({len(alerts)} alert(s))", file=sys.stderr)
    else:
        sys.stdout.write(markdown)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
