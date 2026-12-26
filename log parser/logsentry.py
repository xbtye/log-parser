import argparse
import csv
import json
from pathlib import Path
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta
import re


FAILURE_THRESHOLD = 5
FAILURE_WINDOW = timedelta(minutes=2)

LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
    r"username=(?P<username>[A-Za-z0-9_.-]+) "
    r"ip=(?P<ip>(?:\d{1,3}\.){3}\d{1,3}) "
    r"status=(?P<status>SUCCESS|FAILED)$"
)

SYSLOG_PATTERN = re.compile(
    r"^(?P<month>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
    r"(?P<day>\d{1,2}) (?P<clock>\d{2}:\d{2}:\d{2}) "
    r"\S+ sshd(?:\[\d+\])?: (?P<message>.+)$"
)
AUTH_LOGIN_PATTERN = re.compile(
    r"^(?P<status>Failed password|Accepted (?:password|publickey|keyboard-interactive/pam)) "
    r"for (?:invalid user )?(?P<username>\S+) from (?P<ip>\S+) port \d+ ssh2$"
)
ALERT_FIELDS = ("time", "ip", "user", "count", "rule_name")


def parse_auth_line(line, year=None):
    """Parse sshd login lines from traditional Linux auth.log/syslog."""
    system = SYSLOG_PATTERN.fullmatch(line)
    if system is None:
        return None
    login = AUTH_LOGIN_PATTERN.fullmatch(system.group("message"))
    if login is None:
        return None
    stamp = datetime.strptime(
        f"{system.group('month')} {system.group('day')} {system.group('clock')} "
        f"{year if year is not None else datetime.now().year}",
        "%b %d %H:%M:%S %Y",
    )
    status = "FAILED" if login.group("status").startswith("Failed") else "SUCCESS"
    return {"timestamp": stamp, "username": login.group("username"),
            "ip": login.group("ip"), "status": status}


def parse_log(path, log_format="custom", year=None):
    entries = []
    malformed_count = 0

    with open(path, "r", encoding="utf-8", errors="replace") as log_file:
        for line_number, raw_line in enumerate(log_file, start=1):
            line = raw_line.rstrip("\r\n")
            if not line.strip():
                malformed_count += 1
                print(f"Skipped blank or malformed line {line_number}")
                continue
            try:
                if log_format == "auth":
                    entry = parse_auth_line(line, year)
                else:
                    match = LOG_PATTERN.fullmatch(line)
                    entry = match.groupdict() if match else None
                    if entry:
                        entry["timestamp"] = datetime.strptime(
                            entry["timestamp"], "%Y-%m-%d %H:%M:%S")
            except (ValueError, OverflowError):
                entry = None
            if entry is None:
                malformed_count += 1
                print(f"Skipped unrecognized or malformed line {line_number}")
            else:
                entries.append(entry)

    return entries, malformed_count


def find_window_breaches(entries, field, threshold=FAILURE_THRESHOLD,
                         window=FAILURE_WINDOW):
    """Return actors with at least threshold failures inside any time window."""
    failures_by_actor = defaultdict(list)
    for entry in entries:
        if entry["status"] == "FAILED":
            failures_by_actor[entry[field]].append(entry["timestamp"])

    breaches = {}
    for actor, timestamps in failures_by_actor.items():
        timestamps.sort()
        left = 0
        max_failures = 0
        for right, timestamp in enumerate(timestamps):
            while timestamp - timestamps[left] > window:
                left += 1
            max_failures = max(max_failures, right - left + 1)
        if max_failures >= threshold:
            breaches[actor] = max_failures
    return breaches


def make_alerts(entries):
    alerts = []
    for field, rule in (("ip", "failed_logins_by_ip"),
                        ("username", "failed_logins_by_user")):
        for actor, count in sorted(find_window_breaches(entries, field).items()):
            related = [e for e in entries if e["status"] == "FAILED" and e[field] == actor]
            ip_counts = Counter(e["ip"] for e in related)
            user_counts = Counter(e["username"] for e in related)
            alerts.append({
                "time": max(e["timestamp"] for e in related).isoformat(sep=" "),
                "ip": actor if field == "ip" else ip_counts.most_common(1)[0][0],
                "user": actor if field == "username" else user_counts.most_common(1)[0][0],
                "count": count,
                "rule_name": rule,
            })
    return alerts


def write_exports(alerts, csv_path, json_path):
    with open(csv_path, "w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=ALERT_FIELDS)
        writer.writeheader()
        writer.writerows(alerts)
    with open(json_path, "w", encoding="utf-8") as output:
        json.dump(alerts, output, indent=2)
        output.write("\n")


def print_report(entries, malformed_count, alerts, report_path):
    successes = sum(e["status"] == "SUCCESS" for e in entries)
    failures = sum(e["status"] == "FAILED" for e in entries)
    lines = ["LogsEntry report", "===============",
             f"Total lines: {len(entries) + malformed_count}",
             f"Parsed lines: {len(entries)}", f"Successful logins: {successes}",
             f"Failed logins: {failures}", f"Malformed lines skipped: {malformed_count}", "",
             f"Alerts ({FAILURE_THRESHOLD}+ failures within 2 minutes)"]
    if alerts:
        lines.extend(f"{a['rule_name']}: {a['time']} | IP {a['ip']} | user {a['user']} | {a['count']} failures"
                     for a in alerts)
    else:
        lines.append("No threshold breaches")
    Path(report_path).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n" + "\n".join(lines[:7]))
    print("\nAlert summary")
    print(f"{'TIME':19}  {'IP':15}  {'USER':16}  {'COUNT':>5}  RULE")
    print("-" * 78)
    for a in alerts:
        print(f"{a['time'][:19]:19}  {a['ip'][:15]:15}  {a['user'][:16]:16}  {a['count']:>5}  {a['rule_name']}")
    if not alerts:
        print("No threshold breaches")


def main():
    parser = argparse.ArgumentParser(
        description="Parse login logs and report repeated failures."
    )
    parser.add_argument("--format", choices=("custom", "auth"), default="custom",
                        help="input format (custom key/value or Linux auth.log sshd)")
    parser.add_argument("--year", type=int, help="year for auth.log timestamps (default: current year)")
    parser.add_argument("--csv", default="alerts.csv", help="alert CSV output path")
    parser.add_argument("--json", default="alerts.json", help="alert JSON output path")
    parser.add_argument("--report", default="report.txt", help="readable report output path")
    parser.add_argument(
        "log_file", nargs="?", default="sample_auth.log",
        help="path to the log file (default: sample_auth.log)",
    )
    args = parser.parse_args()

    try:
        entries, malformed_count = parse_log(args.log_file, args.format, args.year)
    except FileNotFoundError:
        print(f"Error: log file not found: {args.log_file}", file=sys.stderr)
        return 1
    except PermissionError:
        print(f"Error: cannot read {args.log_file}; auth.log may require sudo.", file=sys.stderr)
        return 1
    except IsADirectoryError:
        print(f"Error: {args.log_file} is a directory, not a log file.", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"Error: could not read {args.log_file}: {error}", file=sys.stderr)
        return 1
    if not entries and malformed_count == 0:
        print(f"Error: log file is empty: {args.log_file}", file=sys.stderr)
    elif not entries:
        print("Warning: no recognized entries; check --format and the input.", file=sys.stderr)
    alerts = make_alerts(entries)
    try:
        write_exports(alerts, args.csv, args.json)
        print_report(entries, malformed_count, alerts, args.report)
    except OSError as error:
        print(f"Error: could not write output: {error}", file=sys.stderr)
        return 1
    print(f"\nWrote {args.csv}, {args.json}, and {args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
