import argparse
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


def parse_log(path):
    entries = []
    malformed_count = 0

    with open(path, "r", encoding="utf-8") as log_file:
        for line_number, raw_line in enumerate(log_file, start=1):
            line = raw_line.rstrip("\r\n")
            print(line)
            match = LOG_PATTERN.fullmatch(line)
            if match is None:
                malformed_count += 1
                print(f"  Skipped malformed line {line_number}")
                continue
            entry = match.groupdict()
            entry["timestamp"] = datetime.strptime(
                entry["timestamp"], "%Y-%m-%d %H:%M:%S"
            )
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


def main():
    parser = argparse.ArgumentParser(
        description="Parse a generated authentication log file."
    )
    parser.add_argument(
        "log_file", nargs="?", default="sample_auth.log",
        help="path to the log file (default: sample_auth.log)",
    )
    args = parser.parse_args()

    entries, malformed_count = parse_log(args.log_file)
    success_count = sum(entry["status"] == "SUCCESS" for entry in entries)
    failure_count = sum(entry["status"] == "FAILED" for entry in entries)
    failed_entries = [entry for entry in entries if entry["status"] == "FAILED"]
    failures_by_ip = Counter(entry["ip"] for entry in failed_entries)
    failures_by_user = Counter(entry["username"] for entry in failed_entries)

    print("\nSummary")
    print(f"Total lines: {len(entries) + malformed_count}")
    print(f"Parsed lines: {len(entries)}")
    print(f"Successful logins: {success_count}")
    print(f"Failed logins: {failure_count}")
    print(f"Malformed lines skipped: {malformed_count}")

    print("\nTop 5 IPs by failed logins")
    for ip, count in failures_by_ip.most_common(5):
        print(f"{ip}: {count}")

    print("\nTop 5 usernames by failed logins")
    for username, count in failures_by_user.most_common(5):
        print(f"{username}: {count}")

    print(
        f"\nAlerts ({FAILURE_THRESHOLD}+ failures within "
        f"{FAILURE_WINDOW.total_seconds() / 60:g} minutes)"
    )
    ip_breaches = find_window_breaches(entries, "ip")
    user_breaches = find_window_breaches(entries, "username")
    for ip, count in sorted(ip_breaches.items()):
        print(f"IP {ip}: {count} failures")
    for username, count in sorted(user_breaches.items()):
        print(f"Username {username}: {count} failures")
    if not ip_breaches and not user_breaches:
        print("No threshold breaches")


if __name__ == "__main__":
    main()
