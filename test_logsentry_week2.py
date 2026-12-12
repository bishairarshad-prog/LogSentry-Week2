from datetime import datetime, timedelta
from logsentry_week2 import detect_brute_force, detect_password_spraying


def make_record(time, username="ali", ip="192.168.1.99", status="FAILED"):
    return {
        "timestamp": datetime.strptime(time, "%Y-%m-%d %H:%M:%S"),
        "username": username,
        "ip": ip,
        "status": status
    }


# Test 1: Five failures within two minutes should be flagged
def test_brute_force_detected():

    records = [
        make_record("2026-12-08 10:00:00"),
        make_record("2026-12-08 10:00:20"),
        make_record("2026-12-08 10:00:40"),
        make_record("2026-12-08 10:01:00"),
        make_record("2026-12-08 10:01:20")
    ]

    alerts = detect_brute_force(records)

    assert "192.168.1.99" in alerts


# Test 2: Five failures spread over one hour should not be flagged
def test_slow_failures_not_detected():

    records = [
        make_record("2026-12-08 10:00:00"),
        make_record("2026-12-08 10:15:00"),
        make_record("2026-12-08 10:30:00"),
        make_record("2026-12-08 10:45:00"),
        make_record("2026-12-08 11:00:00")
    ]

    alerts = detect_brute_force(records)

    assert "192.168.1.99" not in alerts


# Test 3: Four failures should not trigger an alert
def test_below_threshold_not_detected():

    records = [
        make_record("2026-12-08 10:00:00"),
        make_record("2026-12-08 10:00:20"),
        make_record("2026-12-08 10:00:40"),
        make_record("2026-12-08 10:01:00")
    ]

    alerts = detect_brute_force(records)

    assert "192.168.1.99" not in alerts


# Test 4: Five different usernames from one IP
def test_password_spraying_detected():

    records = [
        make_record("2026-12-08 10:00:00", username="ali"),
        make_record("2026-12-08 10:00:10", username="sara"),
        make_record("2026-12-08 10:00:20", username="ahmed"),
        make_record("2026-12-08 10:00:30", username="admin"),
        make_record("2026-12-08 10:00:40", username="fatima")
    ]

    alerts = detect_password_spraying(records)

    assert "192.168.1.99" in alerts
    
# Test 5: Password spraying within 2 minutes should be detected
def test_password_spraying_within_time_window():

    records = [
        make_record("2026-12-08 10:00:00", username="ali", ip="192.168.1.88"),
        make_record("2026-12-08 10:00:10", username="sara", ip="192.168.1.88"),
        make_record("2026-12-08 10:00:20", username="ahmed", ip="192.168.1.88"),
        make_record("2026-12-08 10:00:30", username="admin", ip="192.168.1.88"),
        make_record("2026-12-08 10:00:40", username="fatima", ip="192.168.1.88")
    ]

    alerts = detect_password_spraying(records)

    assert "192.168.1.88" in alerts


# Test 6: Password spraying spread over one hour should not be detected
def test_slow_password_spraying_not_detected():

    records = [
        make_record("2026-12-08 10:00:00", username="ali", ip="192.168.1.88"),
        make_record("2026-12-08 10:15:00", username="sara", ip="192.168.1.88"),
        make_record("2026-12-08 10:30:00", username="ahmed", ip="192.168.1.88"),
        make_record("2026-12-08 10:45:00", username="admin", ip="192.168.1.88"),
        make_record("2026-12-08 11:00:00", username="fatima", ip="192.168.1.88")
    ]

    alerts = detect_password_spraying(records)

    assert "192.168.1.88" not in alerts
