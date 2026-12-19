from datetime import datetime, timedelta

from logsentry import find_window_breaches


START = datetime(2026, 12, 10, 9, 0, 0)


def make_entry(minutes, seconds, *, ip="192.0.2.1", username="alex",
               status="FAILED"):
    return {
        "timestamp": START + timedelta(minutes=minutes, seconds=seconds),
        "ip": ip,
        "username": username,
        "status": status,
    }


def test_flags_five_failures_within_window():
    entries = [make_entry(0, seconds) for seconds in (0, 10, 20, 30, 40)]

    assert find_window_breaches(entries, "ip") == {"192.0.2.1": 5}


def test_does_not_flag_failures_spread_over_an_hour():
    entries = [make_entry(minutes, 0) for minutes in (0, 15, 30, 45, 60)]

    assert find_window_breaches(entries, "ip") == {}


def test_counts_per_username_and_ignores_successes():
    entries = [
        make_entry(0, seconds, ip=f"192.0.2.{seconds}", username="target")
        for seconds in (0, 10, 20, 30, 40)
    ]
    entries.append(make_entry(0, 50, username="target", status="SUCCESS"))

    assert find_window_breaches(entries, "username") == {"target": 5}
    assert find_window_breaches(entries, "ip") == {}


def test_window_includes_failure_exactly_two_minutes_old():
    entries = [make_entry(0, 0), make_entry(0, 30), make_entry(1, 0),
               make_entry(1, 30), make_entry(2, 0)]

    assert find_window_breaches(entries, "ip") == {"192.0.2.1": 5}
