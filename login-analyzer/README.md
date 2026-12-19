# Login Attempt Analyzer 🔍

A Python tool that reads the Windows **Security** event log, analyzes logon and account-management events, and flags suspicious patterns. It works the way a SOC L1 analyst reviews authentication logs. The results can be exported to JSON and viewed in a simple Arabic dashboard written for non-technical readers.

**Live demo (sample data):** https://talal-alshammari054.github.io/soc-portfolio/login-analyzer/dashboard/

![Dashboard built from the sample data](docs/dashboard-desktop.png)

## Events it reads

| Event ID | Meaning |
|---|---|
| **4624** | Successful logon |
| **4625** | Failed logon |
| **4634** | Logoff |
| **4648** | Logon with explicit credentials (`runas`, "run as different user") |
| **4672** | Special (admin) privileges assigned to a new logon |
| **4720** | User account created |
| **4722 / 4725** | User account enabled / disabled |
| **4726** | User account deleted |
| **4732** | Member added to a local security group |
| **4740** | Account locked out |
| **4767** | Account unlocked |
| **1102** | Security log cleared |

## Detections

| Alert | Logic | Severity | MITRE ATT&CK |
|---|---|---|---|
| Brute force | ≥ 5 failed logons from one source within 10 minutes | High | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing |
| Success after failures | Successful logon preceded by ≥ 3 failures on the same account | Critical | [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts |
| Password spraying | One source fails against ≥ 4 different accounts within 30 minutes | High | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) Password Spraying |
| Off-hours logon | Interactive / RDP logon between 00:00 and 05:00 | Medium | [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts |
| Added to Administrators | A user is added to the local Administrators group | High | [T1098.007](https://attack.mitre.org/techniques/T1098/007/) Additional Local or Domain Groups |
| New account made admin | An account is created and added to Administrators within 30 minutes | Critical | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) Local Account + T1098.007 |
| Security log cleared | Event 1102 | Critical | [T1070.001](https://attack.mitre.org/techniques/T1070/001/) Clear Windows Event Logs |

The console report also shows the most-targeted accounts, top sources, failure reasons (from `SubStatus`) and logon types. It exports every event to CSV.

## Usage

```bash
# Live Security log (run as Administrator)
python login_analyzer.py

# Fictional demo data (sample_events.xml)
python login_analyzer.py --sample

# Also export the results to JSON
python login_analyzer.py --sample --export-json
```

| Mode | CSV | JSON |
|---|---|---|
| `--sample` | `output/sample_report.csv` | `dashboard/data/sample_results.json` (used by the dashboard) |
| live | `output/live_report.csv` | `output/live_results.json` |

There are no external libraries. The tool uses only the Python standard library and the built-in `wevtutil` tool.

## Dashboard

`dashboard/` is a static page (HTML + CSS + JavaScript, Chart.js from a CDN, no build step). It reads `dashboard/data/sample_results.json`.

- Every event and alert is a card with a status: 🟢 normal, 🟡 needs attention, 🔴 dangerous
- Each card answers three questions in plain Arabic: what happened, is it dangerous and why, and what to do
- Technical details (event ID, MITRE technique, time, source) are collapsed under each card
- A summary with counts and a chart, filters by status and event type, right-to-left layout, mobile-friendly

Run it locally (the page loads JSON, so it must be served over http):

```bash
python serve_dashboard.py
# open http://localhost:8000/dashboard/
```

<img src="docs/dashboard-mobile.png" alt="Dashboard on a phone" width="300">

## Sample scenario

`sample_events.xml` contains one fictional day on the machine `WS-01`. Every name, SID and IP in it is made up; the IPs come from the RFC 5737 documentation ranges. The day includes:

- A 2 AM RDP logon that creates a new admin account and then clears the Security log
- A brute-force attack that ends in a successful logon as `administrator`
- Password spraying against six accounts
- Normal activity: logons, a lockout and an unlock, an account disabled and deleted, a `runas` logon

## What I learned

- Reading Windows Security events and the meaning of `LogonType`, `SubStatus` and group SIDs
- Writing time-window detection logic (sliding window) and correlating several events into one alert
- Mapping detections to MITRE ATT&CK
- Explaining security findings to people who are not technical

## Privacy

Reports from the live log contain real usernames, hostnames and IP addresses. All of them are written to `output/`, which is excluded in `.gitignore`. The tool refuses to write live results into `dashboard/`, so the published dashboard only ever shows the fictional sample data.
