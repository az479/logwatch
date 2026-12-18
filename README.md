# logwatch

![tests](https://github.com/az479/logwatch/actions/workflows/tests.yml/badge.svg)

**Find brute-force and password-spray attacks in SSH auth logs — and turn them into a report a human can act on.**

Most servers have thousands of failed-login lines a day and nobody reads them. `logwatch` collapses that noise into one alert per attacking IP, with the timeline, the usernames tried, and — the part that matters — whether a login *succeeded* after the failures.

Pure Python standard library. No dependencies, no agent, no daemon.

---

## Why this exists

A scanner reports "brute force detected on 203.0.113.99". An operator then has to open the log, scroll, and answer three questions: did it work, which account, and how long was the window? That's the 40 minutes between alert and action.

This tool answers those three questions in the alert itself.

---

## Demo

```
$ python logwatch.py --log samples/auth.log --threshold 3
```

```markdown
# Auth log incident report

**Source:** `samples/auth.log`
**Window:** 2026-01-05 10:00:02 → 2026-01-05 10:44:02
**Rule:** 3 failures per IP within 600s

## Summary

| Metric | Value |
| --- | --- |
| Relevant log lines | 18 |
| Failed attempts | 15 |
| Successful logins | 3 |
| Unique attacking IPs | 3 |
| Alerts raised | 3 |
| Success after failures (possible compromise) | 1 |

## Alerts

### 3. `192.0.2.44` — 3 failures ⚠️ login succeeded afterwards

- First attempt: 2026-01-05 10:20:10
- Last attempt: 2026-01-05 10:22:10
- Duration: 120s
- Usernames tried: root

## Recommended next steps

1. Treat every flagged IP as hostile: block at the firewall, no exceptions.
2. Rotate credentials for accounts with a success **after** failures.
3. Check `last -i` and `sudo` history for those accounts.
4. Disable password auth for SSH; keys only.
5. Add fail2ban or an equivalent rate limit on the SSH port.
```

> Replace `samples/auth.log` with `/var/log/auth.log`, or pipe journal output:
> `journalctl -u ssh --since "24 hours ago" --no-pager | python logwatch.py --log -`

---

## Usage

```
python logwatch.py --log auth.log [options]

  --log PATH            auth.log path, or - to read stdin
  --threshold N         failures per IP before alerting (default 5)
  --window SECONDS      sliding window (default 600)
  --year YYYY           syslog lines carry no year — pin it
  --json report.json    machine-readable output for a ticket or pipeline
  --out report.md       write Markdown to a file instead of stdout
```

Exit codes: `0` report produced · `2` no usable log lines.

---

## Design decisions

**Sliding window, not fixed buckets.** Fixed 10-minute buckets miss an attack that starts at 10:09 and ends at 10:11 — it lands in two buckets of 3 and never trips a threshold of 5. The sliding window sees 6.

**One alert per burst, with a cooldown.** After an alert, the IP is muted for one window. A 500-attempt attack yields one line, not ninety-six. Alert fatigue is the actual failure mode of detection systems; a tool that cries 96 times gets filtered to /dev/null by day two.

**`succeeded_after` is a first-class field.** The interesting event is not the failures, it's the success that follows them — that's the possible compromise. Everything else in the report exists to support that one column.

**Honest about parsing.** Syslog has no year, so `--year` exists rather than guessing. Unparseable lines are dropped, not crashed on. If zero events are found, the tool says so and exits `2` instead of printing an empty report that looks clean.

**Report first, JSON second.** The default output is Markdown because it gets pasted into a ticket. JSON is opt-in for automation.

---

## Tests

```
python -m unittest discover -s tests -t . -v
```

14 tests covering line parsing (including malformed and unrelated lines), threshold behaviour, window boundaries, cooldown collapsing, per-IP isolation, compromise detection, and report rendering.

---

## What it doesn't do

- **No IPv6.** SSH logs on dual-stack hosts include `::1` style addresses; this parses IPv4 only.
- **No fail2ban integration.** It reads, it does not block.
- **No year inference.** Timestamps are taken from `--year`.
- **No distributed correlation.** Two hosts attacked by the same IP produce two reports.

Those are deliberate scope cuts, not oversights — a detection tool that tries to do everything explains nothing.

## License

MIT
