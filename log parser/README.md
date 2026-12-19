# LogsEntry: Sample Authentication Log Parser

This beginner project parses a generated authentication log and summarizes successful and failed login attempts.

## Ethics and scope

Scanning or attacking systems you do not own or have written permission to test is illegal. This project uses only generated sample logs; do not use it to access or test systems without authorization.

## Run

```bash
python logsentry.py
```

To parse another log file, pass its path:

```bash
python logsentry.py path/to/auth.log
```

Each valid line must use this format:

```text
2026-12-10 09:15:00 username=alex ip=192.168.1.10 status=SUCCESS
```

Lines that do not match are counted and skipped.

The parser reports failed-login totals by IP and username, then flags an IP or
username with at least 5 failures in any 2-minute window. Change
`FAILURE_THRESHOLD` and `FAILURE_WINDOW` near the top of `logsentry.py` to
adjust the rule.

Run the detection tests with:

```bash
pytest
```
