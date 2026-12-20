# SOC Portfolio

Hands-on projects built while preparing for a SOC Analyst (L1) role: log analysis, detection logic, and incident investigation.

## Projects

| Project | What it does | Skills | Demo |
|---|---|---|---|
| [login-analyzer](login-analyzer/) | Analyzes Windows Security events (logons, account and group changes, log clearing) and detects brute force, password spraying, off-hours logons, new admin accounts and log clearing, each mapped to MITRE ATT&CK. Exports to JSON and shows the results in a plain-Arabic dashboard for non-technical readers | Python, Windows Security logs, detection engineering, MITRE ATT&CK, HTML/CSS/JS | [Live Demo](https://talal-alshammari054.github.io/soc-portfolio/login-analyzer/dashboard/) |
| [process-analyzer](process-analyzer/) | Analyzes Windows process-creation events (Security 4688, Sysmon 1) and detects encoded PowerShell, PowerShell downloads, Office apps starting shells, LOLBin abuse (certutil, mshta, rundll32, regsvr32), discovery bursts, new admin accounts and shadow-copy deletion, each mapped to MITRE ATT&CK. Continues the login-analyzer story and shows the results in the same plain-Arabic dashboard | Python, Windows Security & Sysmon logs, command-line analysis, detection engineering, MITRE ATT&CK, HTML/CSS/JS | [Live Demo](https://talal-alshammari054.github.io/soc-portfolio/process-analyzer/dashboard/) |
| [soc-grc-platform](soc-grc-platform/) | Flask web app that connects a SOC team and a GRC team: upload logon logs, detect brute force, off-hours and unusual-location logons, rank incidents by priority with a technical timeline, then translate each incident into plain-language Arabic/English mapped to ECC-inspired controls, with a risk register, two-way requests and a PDF report. Translation uses fixed templates only (no AI) | Python, Flask, SQLite, detection engineering, GRC and risk management, NCA ECC concepts, secure web development (auth, roles, CSRF) | [Live Demo](https://talal-alshammari054.github.io/soc-portfolio/soc-grc-platform/demo/) |

More projects will be added as the learning plan progresses (Splunk, pcap analysis, incident reports, playbooks).
