# LogsEntry: Authentication Log Parser

This project parses the project's key/value login format or Linux `auth.log`
sshd login lines, detects repeated failures, and exports alerts as CSV and JSON
along with a readable text report.

## Ethics and scope

Scanning or attacking systems you do not own or have written permission to test is illegal. This project uses only generated sample logs; do not use it to access or test systems without authorization.

## Run

```bash
python logsentry.py
```

The default format is the project's key/value format. To parse Linux
`/var/log/auth.log` style lines, select `auth`:

```bash
python logsentry.py --format auth sample_linux_auth.log
```

For a system log, you may need to copy it with suitable permissions first.
Syslog timestamps omit the year, so the parser uses the current year unless
`--year` is supplied. `sample_linux_auth.log` contains fabricated examples.

By default, each run writes `alerts.csv`, `alerts.json`, and `report.txt` in
the current directory. Use `--csv`, `--json`, or `--report` to choose other
paths. Alert rows include time, IP, user, count, and rule name.

Each valid line must use this format:

```text
2026-12-10 09:15:00 username=alex ip=192.168.1.10 status=SUCCESS
```

Lines that do not match are counted and skipped. Blank files and files with no
recognized entries get clear diagnostics; missing and unreadable files produce
helpful errors instead of tracebacks. Invalid UTF-8 bytes are safely replaced
and the affected line is skipped when it cannot be parsed.

The parser reports failed-login totals by IP and username, then flags an IP or
username with at least 5 failures in any 2-minute window. Change
`FAILURE_THRESHOLD` and `FAILURE_WINDOW` near the top of `logsentry.py` to
adjust the rule.

Linux sshd examples supported include `Failed password` (including `invalid
user`) and `Accepted password` or `Accepted publickey` events.

Run the detection tests with:

```bash
pytest
```
