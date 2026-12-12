import re
import csv
from datetime import datetime, timedelta
from collections import Counter, defaultdict

# ==============================
# CONFIGURATION SETTINGS
# ==============================

LOG_FILE = "sample_auth.log"

FAILURE_THRESHOLD = 5
TIME_WINDOW_MINUTES = 2

TOP_IP_LIMIT = 5
PASSWORD_SPRAY_THRESHOLD = 5
# ==============================
# READ AND PARSE LOG FILE
# ==============================

LOG_PATTERN = (
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} "
    r"\d{2}:\d{2}:\d{2}) \| "
    r"username=(?P<username>[A-Za-z0-9_.-]+) \| "
    r"ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3}) \| "
    r"status=(?P<status>SUCCESS|FAILED)$"
)


def read_logs(file_path):
    records = []

    with open(file_path, "r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            line = line.strip()

            match = re.match(LOG_PATTERN, line)

            if match:
                record = match.groupdict()

                record["timestamp"] = datetime.strptime(
                    record["timestamp"],
                    "%Y-%m-%d %H:%M:%S"
                )

                records.append(record)

            else:
                print(f"Warning: Malformed log at line {line_number}")

    return records
# ==============================
# COUNT FAILED LOGIN ATTEMPTS
# ==============================

def analyze_failures(records):

    failed_records = [
        record for record in records
        if record["status"] == "FAILED"
    ]

    ip_counter = Counter(
        record["ip"] for record in failed_records
    )

    user_counter = Counter(
        record["username"] for record in failed_records
    )

    return ip_counter, user_counter
# ==============================
# BRUTE-FORCE DETECTION
# ==============================

def detect_brute_force(records):

    ip_events = defaultdict(list)

    for record in records:
        if record["status"] == "FAILED":
            ip_events[record["ip"]].append(record["timestamp"])

    alerts = {}

    time_window = timedelta(minutes=TIME_WINDOW_MINUTES)

    for ip, timestamps in ip_events.items():

        timestamps.sort()

        left = 0

        for right in range(len(timestamps)):

            while timestamps[right] - timestamps[left] > time_window:
                left += 1

            attempts = right - left + 1

            if attempts >= FAILURE_THRESHOLD:

                alerts[ip] = {
                    "attempts": attempts,
                    "start_time": timestamps[left],
                    "end_time": timestamps[right]
                }

                break

    return alerts
# ==============================
# TOP 5 SUSPICIOUS IP ADDRESSES
# ==============================

def display_top_ips(ip_counter):

    print("\n" + "=" * 55)
    print("          TOP 5 FAILED LOGIN IP ADDRESSES")
    print("=" * 55)

    if not ip_counter:
        print("No failed login attempts found.")
        return

    for rank, (ip, count) in enumerate(
        ip_counter.most_common(TOP_IP_LIMIT), start=1
    ):
        print(f"{rank}. IP Address: {ip} | Failed Attempts: {count}")
# ==============================
# USER-WISE FAILED LOGIN REPORT
# ==============================

def display_user_report(user_counter):

    print("\n" + "=" * 55)
    print("          FAILED LOGIN ATTEMPTS PER USER")
    print("=" * 55)

    if not user_counter:
        print("No failed login attempts found.")
        return

    for username, count in user_counter.most_common():
        print(f"User: {username} | Failed Attempts: {count}")
        
# ==============================
# EXPORT SECURITY REPORT TO CSV
# ==============================

def export_security_report(alerts, spray_alerts):

    with open("security_report.csv", "w", newline="", encoding="utf-8") as file:

        writer = csv.writer(file)

        writer.writerow([
            "Attack Type",
            "IP Address",
            "Failed Attempts",
            "Start Time",
            "End Time",
            "Targeted Users"
        ])

        for ip, details in alerts.items():

            writer.writerow([
                "Brute Force",
                ip,
                details["attempts"],
                details["start_time"],
                details["end_time"],
                ""
            ])

        for ip, usernames in spray_alerts.items():

            writer.writerow([
                "Password Spraying",
                ip,
                "",
                "",
                "",
                ", ".join(usernames)
            ])

    print("\nSecurity report exported: security_report.csv")

# ==============================
# MAIN PROGRAM
# ==============================

def main():

    print("=" * 55)
    print("       SECURELOG - BRUTE FORCE DETECTION SYSTEM")
    print("=" * 55)

    try:
        records = read_logs(LOG_FILE)

        print(f"\nTotal Valid Records: {len(records)}")

        ip_counter, user_counter = analyze_failures(records)

        print(f"Total Failed Logins: {sum(ip_counter.values())}")

        display_top_ips(ip_counter)

        display_user_report(user_counter)

        alerts = detect_brute_force(records)
        spray_alerts = detect_password_spraying(records)
        export_security_report(alerts, spray_alerts)
        print("\n" + "=" * 55)
        print("          PASSWORD SPRAYING ALERTS")
        print("=" * 55)

        if spray_alerts:
            for ip, usernames in spray_alerts.items():
                print("\nWARNING: Possible password spraying!")
                print(f"IP Address: {ip}")
                print(f"Targeted Users: {', '.join(usernames)}")
        else:
            print("No password spraying activity detected.")

        print("\n" + "=" * 55)
        print("             SECURITY ALERTS")
        print("=" * 55)

        if alerts:
            for ip, details in alerts.items():
                print(f"\nWARNING: Brute-force activity detected!")
                print(f"IP Address: {ip}")
                print(f"Failed Attempts: {details['attempts']}")
                print(f"Start Time: {details['start_time']}")
                print(f"End Time: {details['end_time']}")
        else:
            print("No brute-force activity detected.")

    except FileNotFoundError:
        print(f"\nERROR: {LOG_FILE} not found!")
        print("Please check that the log file is in the project folder.")


# ==============================
# PASSWORD SPRAYING DETECTION
# ==============================


def detect_password_spraying(records):

    ip_events = defaultdict(list)

    for record in records:
        if record["status"] == "FAILED":
            ip_events[record["ip"]].append(
                (record["timestamp"], record["username"])
            )

    alerts = {}

    time_window = timedelta(minutes=TIME_WINDOW_MINUTES)

    for ip, events in ip_events.items():

        events.sort(key=lambda event: event[0])

        for right in range(len(events)):

            usernames = set()

            for left in range(right, -1, -1):

                if events[right][0] - events[left][0] > time_window:
                    break

                usernames.add(events[left][1])

            if len(usernames) >= PASSWORD_SPRAY_THRESHOLD:
                alerts[ip] = sorted(usernames)
                break

    return alerts
if __name__ == "__main__":
    main()