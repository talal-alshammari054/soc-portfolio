# Process Creation Analyzer 🔍

A Python tool that reads Windows **process-creation** events (Security 4688, and Sysmon Event 1 when Sysmon is installed) and flags suspicious command lines. It works the way a SOC L1 analyst reviews what ran on a machine after a logon. The results can be exported to JSON and viewed in a simple Arabic dashboard written for non-technical readers.

It continues the story from [login-analyzer](../login-analyzer/): same machine, same day, same people. login-analyzer shows how the attackers got in. This tool shows what they ran once they were inside.

**Live demo (sample data):** https://talal-alshammari054.github.io/soc-portfolio/process-analyzer/dashboard/

![Dashboard built from the sample data](docs/dashboard-desktop.png)

## Events it reads

| Log | Event ID | Meaning |
|---|---|---|
| Security | **4688** | A new process was created. Needs "Audit Process Creation", and the command line only appears when command-line logging is on |
| Sysmon | **1** | Process creation. Optional; adds file hashes and the parent's command line |

When both logs record the same process, the Sysmon copy is kept. `conhost.exe` and the `net1.exe` that `net.exe` always starts are filtered out as noise.

## Detections

| Alert | Logic | Severity | MITRE ATT&CK |
|---|---|---|---|
| Office app starts a shell | An Office app (Word, Excel, PowerPoint, Outlook...) starts cmd, PowerShell, mshta, rundll32, certutil, etc. | Critical | [T1566.001](https://attack.mitre.org/techniques/T1566/001/) Spearphishing Attachment + [T1204.002](https://attack.mitre.org/techniques/T1204/002/) Malicious File |
| Shadow copies deleted | `vssadmin delete shadows`, `wmic shadowcopy delete`, `wbadmin delete catalog`, `bcdedit ... recoveryenabled no` | Critical | [T1490](https://attack.mitre.org/techniques/T1490/) Inhibit System Recovery |
| New account made admin | `net user X /add`, then X is added to Administrators within 30 minutes | Critical | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) Local Account + [T1098.007](https://attack.mitre.org/techniques/T1098/007/) Additional Local or Domain Groups |
| Added to Administrators | `net localgroup administrators X /add` | High | [T1098.007](https://attack.mitre.org/techniques/T1098/007/) Additional Local or Domain Groups |
| Encoded PowerShell | `-enc` / `-EncodedCommand` (any short form). The Base64 is decoded and shown | High | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) PowerShell + [T1027.010](https://attack.mitre.org/techniques/T1027/010/) Command Obfuscation |
| PowerShell download | `DownloadString`, `Invoke-WebRequest`, `IWR`, `Net.WebClient`, etc., in the command line or in the decoded command | High | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) PowerShell + [T1105](https://attack.mitre.org/techniques/T1105/) Ingress Tool Transfer |
| Suspicious LOLBin use | `certutil -urlcache`, `mshta http://...`, `rundll32` loading a DLL from a user folder, `regsvr32 /i:http://... scrobj.dll` | High | [T1105](https://attack.mitre.org/techniques/T1105/), [T1218.005](https://attack.mitre.org/techniques/T1218/005/) Mshta, [T1218.011](https://attack.mitre.org/techniques/T1218/011/) Rundll32, [T1218.010](https://attack.mitre.org/techniques/T1218/010/) Regsvr32 |
| Discovery burst | ≥ 3 different discovery commands (`whoami`, `net user`, `net localgroup`, `ipconfig /all`, `systeminfo`...) by one user within 5 minutes | Medium | [T1033](https://attack.mitre.org/techniques/T1033/), [T1087.001](https://attack.mitre.org/techniques/T1087/001/), [T1069.001](https://attack.mitre.org/techniques/T1069/001/), [T1016](https://attack.mitre.org/techniques/T1016/) and others |
| Program in a user-writable folder | The program itself runs from Temp, AppData, Downloads or `C:\Users\Public` (OneDrive and Teams are allowed) | Medium | [T1204.002](https://attack.mitre.org/techniques/T1204/002/) Malicious File |
| Account created | `net user X /add` that is not followed by an admin add | Medium | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) Local Account (T1136.002 with `/domain`) |

The console report also shows the top processes, users and parent → child pairs. It exports every event to CSV.

## Usage

```bash
# Live logs (run as Administrator)
python process_analyzer.py

# Fictional demo data (sample_events.xml)
python process_analyzer.py --sample

# Also export the results to JSON
python process_analyzer.py --sample --export-json
```

| Mode | CSV | JSON |
|---|---|---|
| `--sample` | `output/sample_report.csv` | `dashboard/data/sample_results.json` (used by the dashboard) |
| live | `output/live_report.csv` | `output/live_results.json` |

Process auditing is **off** by default on Windows. In live mode the tool checks it and explains how to turn it on:

```bash
# Record event 4688 (Administrator command prompt)
auditpol /set /subcategory:{0CCE922B-69AE-11D9-BED3-505054503030} /success:enable

# Include the command line in 4688
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
```

Only programs started after the change are recorded. The GUID form of `auditpol` works on every Windows language.

There are no external libraries. The tool uses only the Python standard library and the built-in `wevtutil` and `auditpol` tools.

## Dashboard

`dashboard/` is a static page (HTML + CSS + JavaScript, Chart.js from a CDN, no build step). It reads `dashboard/data/sample_results.json`. It uses the same design as the login-analyzer dashboard.

- Every process and alert is a card with a status: 🟢 normal, 🟡 needs attention, 🔴 dangerous
- Each card answers three questions in plain Arabic: what happened, is it dangerous and why, and what to do
- Command lines are shown as they ran, and encoded PowerShell is shown decoded
- Technical details (path, parent process, MITRE technique, integrity level, PID, hash) are collapsed under each card
- Filters by status, alert type and log (Security / Sysmon), right-to-left layout, mobile-friendly

Run it locally (the page loads JSON, so it must be served over http):

```bash
python serve_dashboard.py
# open http://localhost:8000/dashboard/
```

<img src="docs/dashboard-mobile.png" alt="Dashboard on a phone" width="300">

## Sample scenario

`sample_events.xml` contains the same fictional day on the machine `WS-01` as login-analyzer: the commands that ran after the logons seen there. Every name, SID, hash and password in it is made up; the IPs come from the RFC 5737 documentation ranges. The day includes:

- 02:14: `noura`, logged on over RDP at night, runs `whoami`, `net user`, `net localgroup` and `ipconfig /all` in 45 seconds
- The same session downloads a script with PowerShell and `update.exe` with `certutil`, runs it from `C:\Users\Public`, creates `svc_backup`, makes it an administrator and deletes all shadow copies
- 09:40: `sara` opens `Invoice_Dec2026.docm` from Downloads. Word starts hidden, encoded PowerShell that downloads from `198.51.100.77` (recorded by Sysmon and Security)
- 10:03: `203.0.113.45`, which brute-forced the `administrator` account in login-analyzer, runs encoded PowerShell, `rundll32`, `regsvr32` and `mshta` through WMI
- 11:00: `ahmed` runs an installer from Downloads (needs attention: probably fine, but worth a question)
- 11:20: `khalid` adds `faisal` to Administrators (high: confirm it was approved)
- Normal activity: Explorer, Chrome, OneDrive, Excel printing, an admin restarting a service, single `net user` and `ipconfig` lookups, an account disabled and deleted

## What I learned

- What event 4688 and Sysmon Event 1 record, and why process auditing and command-line logging must be turned on first
- Reading command lines the way an analyst does: decoding `-EncodedCommand`, spotting LOLBins and parent → child chains such as Word → PowerShell
- Correlating several commands into one alert (discovery burst, new account made admin) instead of judging each one alone
- Keeping false positives down with allowlists and context, for example `rundll32` from System32 vs. from Temp
- Mapping detections to MITRE ATT&CK and explaining them to people who are not technical

## Privacy

Command lines from a real machine can contain usernames, file paths, server names and sometimes passwords. All live reports are written to `output/`, which is excluded in `.gitignore`. The tool refuses to write live results into `dashboard/`, so the published dashboard only ever shows the fictional sample data. Passwords typed in `net user NAME PASSWORD /add` are replaced with `********` in every report. Other secrets in command lines are not hidden, so treat `output/` as sensitive.
