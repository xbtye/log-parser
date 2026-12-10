"""Parse generated authentication logs and summarize login results."""

import argparse
import re


LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
    r"username=(?P<username>[A-Za-z0-9_.-]+) "
    r"ip=(?P<ip>(?:\d{1,3}\.){3}\d{1,3}) "
    r"status=(?P<status>SUCCESS|FAILED)$"
)


def parse_log(path):
    """Print every input line and return parsed entries and malformed count."""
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
            entries.append(match.groupdict())

    return entries, malformed_count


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

    print("\nSummary")
    print(f"Total lines: {len(entries) + malformed_count}")
    print(f"Parsed lines: {len(entries)}")
    print(f"Successful logins: {success_count}")
    print(f"Failed logins: {failure_count}")
    print(f"Malformed lines skipped: {malformed_count}")


if __name__ == "__main__":
    main()
