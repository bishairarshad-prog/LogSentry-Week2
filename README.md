# LogSentry – Advanced Authentication Log Analyzer
### Week 2 | Cybersecurity Internship Project

**Project:** LogSentry – Brute Force & Password Spraying Detection  
**Language:** Python  
**Testing Framework:** Pytest  
**Platform:** Windows  
**Project Level:** Beginner to Intermediate

---

## 1. Project Overview

LogSentry is a Python-based authentication log analysis tool designed to identify suspicious login activities and detect potential security threats.

In Week 1, the project focused on reading authentication logs and extracting important login information, including timestamps, usernames, IP addresses, and login statuses.

In Week 2, the analyzer was enhanced with advanced detection capabilities to identify repeated failed login attempts, monitor suspicious IP addresses, detect potential brute-force attacks, and identify password spraying patterns.

The project also generates a CSV security report and includes automated tests to verify the detection logic.

## 2. Project Objectives

The main objectives of Week 2 were:

- Analyze failed login attempts from authentication logs.
- Track failed attempts by IP address and username.
- Identify IP addresses generating repeated login failures.
- Detect brute-force activity within a configurable time window.
- Identify potential password spraying activity.
- Display the top five IP addresses with failed login attempts.
- Generate a structured CSV security report.
- Validate detection logic using automated tests.

## 3. Understanding the Security Threats

### 3.1 Brute-Force Attack

A brute-force attack occurs when an attacker repeatedly attempts to log in using different password guesses until the correct password is found.

**Example:**

An IP address attempts to log in to an account five times within two minutes, and all attempts fail.

LogSentry checks the number of failed attempts within the configured time window and generates an alert when the threshold is reached.

### 3.2 Password Spraying

Password spraying is an attack technique in which an attacker tries a small number of commonly used passwords against multiple user accounts.

Instead of repeatedly targeting one account, the attacker attempts authentication against different usernames.

**Example:**

A single IP address generates failed login attempts against five different usernames within two minutes.

LogSentry identifies this pattern by counting unique usernames targeted by each IP address within the configured time window.

## 4. Features Implemented

| Feature | Description |
|---|---|
| Failed Login Tracking | Counts failed login attempts for each IP and username. |
| Configurable Threshold | Allows adjustment of the required number of failed attempts. |
| Time-Based Detection | Checks login failures within a defined time period. |
| Brute-Force Detection | Identifies repeated failed attempts from the same IP. |
| Top 5 IP Analysis | Displays IP addresses with the highest number of failed logins. |
| Password Spraying Detection | Identifies multiple usernames targeted by one IP. |
| CSV Report Export | Saves detected security alerts in a CSV file. |
| Error Handling | Skips malformed log entries and reports their line numbers. |
| Automated Testing | Uses pytest to validate detection conditions. |

## 5. Project Configuration

The detection settings are defined at the beginning of `logsentry_week2.py`.

```python
LOG_FILE = "sample_auth.log"

FAILURE_THRESHOLD = 5
TIME_WINDOW_MINUTES = 2

TOP_IP_LIMIT = 5
PASSWORD_SPRAY_THRESHOLD = 5
```

**Configuration Explanation:**

- `LOG_FILE`: Specifies the authentication log file to analyze.
- `FAILURE_THRESHOLD`: Sets the minimum number of failed attempts required to trigger a brute-force alert.
- `TIME_WINDOW_MINUTES`: Defines the time period used for brute-force detection.
- `TOP_IP_LIMIT`: Controls how many IP addresses appear in the top failed-login report.
- `PASSWORD_SPRAY_THRESHOLD`: Sets the minimum number of unique usernames required for a password spraying alert.

These settings make the analyzer easier to customize without changing its detection functions.

## 6. How the System Works

The analyzer follows a structured workflow:

1. **Read Log File:** Opens the sample authentication log file.
2. **Parse Records:** Uses regular expressions to extract timestamps, usernames, IP addresses, and login statuses.
3. **Validate Records:** Converts timestamps into Python datetime objects and skips malformed entries.
4. **Track Failures:** Counts failed login attempts by IP address and username.
5. **Analyze IP Addresses:** Displays the top five IP addresses with the highest failure counts.
6. **Detect Brute Force:** Uses a sliding time window to identify repeated failures within the configured period.
7. **Detect Password Spraying:** Checks whether one IP address targets multiple unique usernames within the configured time window.
8. **Export Report:** Writes detected security alerts into a CSV file.

## 7. Detection Methodology

### 7.1 Failed Login Analysis

The analyzer filters records where the login status is `FAILED`.

It uses Python's `Counter` and `defaultdict` collections to organize failed attempts by IP address and username.

This helps identify which IP addresses and user accounts are experiencing repeated authentication failures.

### 7.2 Sliding Time Window Detection

A sliding time window is used to detect brute-force activity.

Instead of checking only the total number of failed attempts, the analyzer examines timestamps to determine whether the required number of failures occurred within the configured time period.

**Detection Configuration:**

- Failure threshold: 5 attempts
- Time window: 2 minutes

**Example from the sample log:**

| Time | Login Result |
|---|---|
| 10:00:00 | FAILED |
| 10:00:20 | FAILED |
| 10:00:40 | FAILED |
| 10:01:00 | FAILED |
| 10:01:20 | FAILED |

All five attempts occurred within one minute and twenty seconds.

Therefore, the configured brute-force threshold is reached and a security alert is generated.

### 7.3 Password Spraying Analysis

For password spraying detection, the analyzer groups failed login events by IP address.

It then checks the number of unique usernames targeted within the configured time window.

If the number of unique usernames reaches the configured threshold, the IP address is reported as a potential password spraying source.

## 8. CSV Security Report

LogSentry automatically generates a file named:

`security_report.csv`

The report contains the following fields:

| Column | Purpose |
|---|---|
| Attack Type | Identifies the detected activity. |
| IP Address | Shows the source IP address. |
| Failed Attempts | Records the number of attempts for brute-force alerts. |
| Start Time | Shows the beginning of the detected activity window. |
| End Time | Shows the end of the detected activity window. |
| Targeted Users | Lists usernames associated with password spraying alerts. |

The CSV format makes the results easier to review, share, and use for further analysis.

## 9. Testing and Validation

Automated testing was implemented using the pytest framework.

The test file is:

`test_logsentry_week2.py`

The test cases verify the following conditions:

| Test Case | Expected Result |
|---|---|
| Five failed attempts within two minutes | Brute-force alert detected |
| Five failures spread over one hour | No brute-force alert |
| Only four failed attempts | No brute-force alert |
| Five unique usernames targeted | Password spraying detected |
| Five unique usernames within two minutes | Password spraying detected |
| Five unique usernames spread over one hour | No password spraying alert |

**Test Execution Command:**

```bash
python -m pytest -v
```

**Testing Result: 6 Passed**

All six automated test cases passed successfully.

## 10. Actual Project Execution Results

When the analyzer was executed against the sample authentication log, it produced the following results:

- Total valid records: 56
- Total failed login attempts: 26
- Top five failed-login IP addresses displayed successfully.
- Failed login attempts grouped by username.
- Brute-force activity detected from `192.168.1.99`.
- Five failed attempts detected within the configured time window.
- CSV security report generated successfully.

**Password Spraying Result:**

No password spraying activity was detected in the current sample log. This is an expected result because the sample does not contain five unique usernames targeted by the same IP within the configured two-minute window.

**Malformed Log Handling:**

Two invalid log entries were identified and skipped without stopping the analysis.

## 11. Project Structure

```text
SecureLog-Analyzer/
│
├── logsentry.py
├── logsentry_week2.py
├── test_logsentry_week2.py
├── sample_auth.log
├── security_report.csv
├── README.md
├── README_Week2.md
│
└── screenshots/
    ├── 06-week2-bruteforce-detection.png
    ├── 07-top-failed-ips.png
    ├── 08-pytest-results.png
    ├── 09-password-spraying-test.png
    └── 10-csv-security-report.png
```

## 12. How to Run the Project

**Prerequisites:**
- Python 3 installed.
- VS Code or another Python editor.
- Pytest installed for automated testing.

**Step 1 – Open the Project Folder**

Open the SecureLog-Analyzer project directory in VS Code.

**Step 2 – Install Pytest**

```bash
python -m pip install pytest
```

**Step 3 – Run the Analyzer**

```bash
python logsentry_week2.py
```

**Step 4 – Run Automated Tests**

```bash
python -m pytest -v
```

**Step 5 – Review the CSV Report**

Open `security_report.csv` in VS Code or Microsoft Excel to inspect the generated security alerts.

## 13. Skills and Technologies Learned

During this project, the following technical skills were practiced:

- Python programming and functions.
- Regular expressions for log parsing.
- Date and time handling.
- Collections such as Counter and defaultdict.
- Authentication log analysis.
- Brute-force attack detection.
- Password spraying detection.
- Sliding window algorithm.
- CSV file handling and report generation.
- Exception handling and malformed record validation.
- Automated testing with pytest.
- GitHub project documentation.

## 14. Ethical and Legal Considerations

This project uses generated sample authentication logs containing fictional usernames and private IP addresses.

It is developed strictly for educational and defensive cybersecurity purposes.

Authentication logs should only be analyzed when they belong to systems that you own or when explicit permission has been granted by the system owner.

The project does not perform real login attempts or attack external systems. It analyzes existing sample log records to demonstrate defensive security monitoring.

## 15. Conclusion

Week 2 successfully extended the original LogSentry project from basic authentication log parsing into a more advanced security analysis tool.

The upgraded analyzer can track failed login attempts, identify suspicious IP addresses, detect brute-force patterns, check for password spraying activity, and export security alerts into a structured CSV report.

Automated testing further validates the detection logic and helps ensure that the system behaves correctly under different conditions.

This project demonstrates practical Python programming skills and introduces important concepts used in defensive cybersecurity monitoring and security log analysis.

## 16. Project Screenshots

### 16.1 Brute-Force Detection
![Brute Force Detection](screenshots/06-week2-bruteforce-detection.png)

### 16.2 Top Failed Login IPs
![Top Failed IPs](screenshots/07-top-failed-ips.png)

### 16.3 Pytest Results
![Pytest Results](screenshots/08-pytest-results.png)

### 16.4 Password Spraying Tests
![Password Spraying Tests](screenshots/09-password-spraying-test.png)

### 16.5 CSV Security Report
![CSV Security Report](screenshots/10-csv-security-report.png)

---

**Project:** LogSentry – SecureLog Analyzer  
**Internship:** SkillMe Remote Cybersecurity Internship  
**Week:** 2
