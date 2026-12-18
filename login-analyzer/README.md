# Login Attempt Analyzer 🔍

A Python tool that reads the Windows **Security** event log, analyzes logon events, and flags suspicious patterns. It is how a SOC L1 analyst looks at authentication logs.

## What it does

| Event ID | Meaning |
|---|---|
| **4624** | Successful logon |
| **4625** | Failed logon |

**Detections:**

| Alert | Logic | MITRE ATT&CK |
|---|---|---|
| Possible brute force | ≥ 5 failed logons from one source within 10 minutes | T1110 – Brute Force |
| Success after failures | Successful logon preceded by ≥ 3 failures on the same account | T1078 – Valid Accounts |

The report shows the most-targeted accounts, top sources, failure reasons (from `SubStatus`), and logon types, and exports every event to CSV.

## Usage

```bash
# Live Security log (run as Administrator)
python login_analyzer.py

# Demo data (simulated brute-force attack)
python login_analyzer.py --sample
```

No external libraries. It uses only the Python standard library and the built-in `wevtutil` tool.

## What I learned

- Reading Windows Security events and the meaning of `LogonType` and `SubStatus`
- Writing time-window detection logic (sliding window)
- Mapping detections to MITRE ATT&CK

## Privacy

`login_events_report.csv` contains real usernames and addresses from the machine. It is excluded in `.gitignore` and must not be uploaded.
