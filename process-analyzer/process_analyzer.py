"""
Process Creation Analyzer

Reads Windows process-creation events and flags suspicious command lines the way
a SOC L1 analyst would.

Events read:
  Security 4688   A new process has been created (needs "Audit Process Creation")
  Sysmon 1        Process creation (only if Sysmon is installed; richer: hashes,
                  parent command line). When both logs record the same process,
                  the Sysmon copy is kept.

Detections (MITRE ATT&CK):
  Encoded PowerShell (-enc / -EncodedCommand) ..... T1059.001 + T1027.010
  PowerShell downloading from the internet ........ T1059.001 + T1105
  Program running from Temp/AppData/Downloads/Public T1204.002
  Office app (Word, Excel...) starting a shell ..... T1566.001 + T1204.002
  Suspicious LOLBin use (certutil, mshta,
    rundll32, regsvr32) ........................... T1105 / T1218.005 / .011 / .010
  Burst of discovery commands (whoami, net user,
    net localgroup, ipconfig /all...) ............. T1033 / T1087.001 / T1069.001 / T1016 ...
  Shadow copies / backups deleted ................. T1490
  Account created with "net user /add" ............ T1136.001 (.002 with /domain)
  Account added to Administrators ................. T1098.007
  New account made administrator (within 30 min) .. T1136.001 + T1098.007

Usage:
  python process_analyzer.py            # live logs (needs Administrator)
  python process_analyzer.py --sample   # bundled demo data (sample_events.xml)
  add --export-json to also save the results as JSON:
    demo data -> dashboard/data/sample_results.json   (for the dashboard)
    live data -> output/live_results.json             (git-ignored, never published)

Privacy: command lines from a real machine can contain usernames, paths, server
names and sometimes passwords. Live results only ever go to output/. The one password
the tool knows how to spot ("net user NAME PASSWORD /add") is replaced with ******** in
every report, but other secrets in command lines are not hidden.
"""

import argparse
import base64
import csv
import ctypes
import json
import ntpath
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:
    import winreg
except ImportError:  # not Windows
    winreg = None

# ---------------------------------------------------------------------------
# Detection settings - tweak them and see how the results change
# ---------------------------------------------------------------------------
RECON_MIN_COMMANDS = 3                    # different discovery commands by one user...
RECON_WINDOW = timedelta(minutes=5)       # ...within this time window
DUPLICATE_WINDOW = timedelta(seconds=2)   # same process seen in Security and Sysmon
NEW_ADMIN_WINDOW = timedelta(minutes=30)  # account created -> added to Administrators

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
SAMPLE_FILE = BASE_DIR / "sample_events.xml"
# Everything written to output/ may contain real usernames, hostnames and command lines.
# The folder is git-ignored and must never be committed.
OUTPUT_DIR = BASE_DIR / "output"
# The dashboard is committed and published, so it may only ever read demo results.
DASHBOARD_DIR = BASE_DIR / "dashboard"
SAMPLE_JSON = DASHBOARD_DIR / "data" / "sample_results.json"
LIVE_JSON = OUTPUT_DIR / "live_results.json"

# Demo timestamps are stored in UTC (like real Windows events) and shown in
# Saudi time (UTC+3), so the demo gives the same result on every machine.
SAMPLE_TZ = timezone(timedelta(hours=3))

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

SECURITY_CHANNEL = "Security"
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
# "Audit Process Creation" - the GUID works on every Windows language, the name does not
PROCESS_AUDIT_GUID = "{0CCE922B-69AE-11D9-BED3-505054503030}"
CMDLINE_REG_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
CMDLINE_REG_VALUE = "ProcessCreationIncludeCmdLine_Enabled"

# event id -> (name, log)
EVENT_TYPES = {
    4688: ("Process created", "Security"),
    1: ("Process created", "Sysmon"),
}
STATUS_RANK = {"normal": 0, "attention": 1, "critical": 2}

MITRE_TECHNIQUES = {
    "T1059.001": "Command and Scripting Interpreter: PowerShell",
    "T1027.010": "Obfuscated Files or Information: Command Obfuscation",
    "T1105": "Ingress Tool Transfer",
    "T1140": "Deobfuscate/Decode Files or Information",
    "T1204.002": "User Execution: Malicious File",
    "T1566.001": "Phishing: Spearphishing Attachment",
    "T1218.005": "System Binary Proxy Execution: Mshta",
    "T1218.010": "System Binary Proxy Execution: Regsvr32",
    "T1218.011": "System Binary Proxy Execution: Rundll32",
    "T1033": "System Owner/User Discovery",
    "T1087.001": "Account Discovery: Local Account",
    "T1069.001": "Permission Groups Discovery: Local Groups",
    "T1069.002": "Permission Groups Discovery: Domain Groups",
    "T1135": "Network Share Discovery",
    "T1201": "Password Policy Discovery",
    "T1016": "System Network Configuration Discovery",
    "T1049": "System Network Connections Discovery",
    "T1057": "Process Discovery",
    "T1082": "System Information Discovery",
    "T1482": "Domain Trust Discovery",
    "T1490": "Inhibit System Recovery",
    "T1098.007": "Account Manipulation: Additional Local or Domain Groups",
    "T1136.001": "Create Account: Local Account",
    "T1136.002": "Create Account: Domain Account",
}

# TokenElevationType in 4688 - was the process started "as administrator"?
ELEVATION_TYPES = {
    "%%1936": "Full token (UAC off or built-in Administrator)",
    "%%1937": "Elevated (Run as administrator)",
    "%%1938": "Limited (not elevated)",
}
# MandatoryLabel in 4688 -> the same names Sysmon uses for IntegrityLevel
INTEGRITY_LEVELS = {
    "S-1-16-4096": "Low",
    "S-1-16-8192": "Medium",
    "S-1-16-8448": "MediumPlus",
    "S-1-16-12288": "High",
    "S-1-16-16384": "System",
}

POWERSHELL = {"powershell.exe", "pwsh.exe", "powershell_ise.exe"}
OFFICE_APPS = {
    "winword.exe": "Word", "excel.exe": "Excel", "powerpnt.exe": "PowerPoint",
    "outlook.exe": "Outlook", "msaccess.exe": "Access", "mspub.exe": "Publisher",
    "onenote.exe": "OneNote",
}
# Programs an Office document has no normal reason to start
SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
          "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe"}

# Folders any user can write to - malware likes to run from them
SUSPICIOUS_DIRS = [
    ("\\appdata\\local\\temp\\", "Temp"),
    ("\\windows\\temp\\", "Windows Temp"),
    ("\\downloads\\", "Downloads"),
    ("\\users\\public\\", "Public"),
    ("\\appdata\\", "AppData"),
]
# Well-known programs that normally live in AppData. An attacker can drop a file
# here too, so a real SOC would also check the signature and hash.
ALLOWED_USER_PATHS = (
    "\\appdata\\local\\microsoft\\onedrive\\",
    "\\appdata\\local\\microsoft\\teams\\",
    "\\appdata\\local\\microsoft\\windowsapps\\",
)
USER_WRITABLE_RE = re.compile(r"\\(?:appdata|temp|downloads|users\\public|programdata)\\", re.I)

DOWNLOAD_RE = re.compile(
    r"downloadstring|downloadfile|downloaddata|invoke-webrequest|invoke-restmethod|"
    r"start-bitstransfer|net\.webclient|\b(?:iwr|irm|wget|curl)\b", re.I)
URL_RE = re.compile(r"https?://[^\s'\")]+", re.I)
NET_SUBCOMMAND_RE = re.compile(r"\bnet1?(?:\.exe)?\"?\s+(\w+)", re.I)

# Discovery programs: image name -> (label, MITRE technique)
DISCOVERY_PROGRAMS = {
    "whoami.exe": ("whoami", "T1033"),
    "quser.exe": ("quser", "T1033"),
    "ipconfig.exe": ("ipconfig", "T1016"),
    "arp.exe": ("arp", "T1016"),
    "route.exe": ("route", "T1016"),
    "netstat.exe": ("netstat", "T1049"),
    "systeminfo.exe": ("systeminfo", "T1082"),
    "hostname.exe": ("hostname", "T1082"),
    "tasklist.exe": ("tasklist", "T1057"),
    "nltest.exe": ("nltest", "T1482"),
}
NET_DISCOVERY = {
    "user": "T1087.001", "users": "T1087.001", "localgroup": "T1069.001",
    "group": "T1069.002", "share": "T1135", "accounts": "T1201",
}
NET_CHANGES = ("/add", "/delete", "/del", "/active")   # these change things, not discovery

# "net user NAME [PASSWORD] /add" creates an account. Group 1 = name, group 2 = password (if any).
NET_USER_ADD_RE = re.compile(
    r'\bnet1?(?:\.exe)?"?\s+user\s+("[^"]+"|[^\s/]+)(?:\s+(?!/)("[^"]*"|\S+))?[^\n]*?/add\b', re.I)
# "net localgroup GROUP MEMBER /add" adds a member. Group 1 = group, group 2 = member.
NET_GROUP_ADD_RE = re.compile(
    r'\bnet1?(?:\.exe)?"?\s+localgroup\s+("[^"]+"|\S+)\s+("[^"]+"|[^\s/]+)\s+/add\b', re.I)
NET_USER_ENABLE_RE = re.compile(
    r'\bnet1?(?:\.exe)?"?\s+user\s+("[^"]+"|[^\s/]+)\s+/active:yes\b', re.I)
# The local Administrators group (the second name is the Arabic Windows name)
ADMIN_GROUP_NAMES = {"administrators", "المسؤولون"}

# Deleting shadow copies or backups so the victim cannot restore (ransomware step)
RECOVERY_KILLERS = [
    ("vssadmin.exe", re.compile(r"delete\s+shadows|resize\s+shadowstorage", re.I)),
    ("wmic.exe", re.compile(r"shadowcopy\s+delete", re.I)),
    ("wbadmin.exe", re.compile(r"delete\s+(?:catalog|systemstatebackup|backup)", re.I)),
    ("bcdedit.exe", re.compile(r"recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures", re.I)),
    ("powershell.exe", re.compile(r"win32_shadowcopy.*(?:delete|remove-)", re.I)),
    ("pwsh.exe", re.compile(r"win32_shadowcopy.*(?:delete|remove-)", re.I)),
]


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------
@dataclass
class ProcessEvent:
    event_id: int
    time: datetime
    user: str = ""
    domain: str = ""
    user_sid: str = ""
    pid: int = 0
    parent_pid: int = 0
    image: str = ""               # full path of the new process
    command_line: str = ""
    parent_image: str = ""
    parent_command_line: str = ""  # Sysmon only
    integrity: str = ""
    elevation: str = ""           # 4688 only
    hashes: str = ""              # Sysmon only
    decoded_command: str = ""     # filled in for -EncodedCommand
    status: str = "normal"
    alert_ids: list[int] = field(default_factory=list)
    index: int = 0

    @property
    def log(self) -> str:
        return EVENT_TYPES[self.event_id][1]

    @property
    def name(self) -> str:
        return EVENT_TYPES[self.event_id][0]

    @property
    def process_name(self) -> str:
        return ntpath.basename(self.image)

    @property
    def parent_name(self) -> str:
        return ntpath.basename(self.parent_image)

    @property
    def exe(self) -> str:
        return self.process_name.lower()

    @property
    def parent_exe(self) -> str:
        return self.parent_name.lower()

    @property
    def full_command(self) -> str:
        """Command line plus the decoded -EncodedCommand text, for keyword checks."""
        return f"{self.command_line}\n{self.decoded_command}"


@dataclass
class Alert:
    kind: str
    severity: str             # CRITICAL / HIGH / MEDIUM
    title: str
    mitre: list[str]
    events: list[ProcessEvent]
    source: str = ""          # remote host the command talks to, if any
    actor: str = ""
    users: list[str] = field(default_factory=list)
    details: list[str] = field(default_factory=list)
    id: int = 0

    @property
    def status(self) -> str:
        return "attention" if self.severity == "MEDIUM" else "critical"

    @property
    def time(self) -> datetime:
        return self.events[0].time

    @property
    def time_end(self) -> datetime:
        return self.events[-1].time


@dataclass
class LiveLogs:
    security_xml: str = ""
    sysmon_xml: str = ""
    sysmon_installed: bool = False
    audit_enabled: bool | None = None      # None = could not tell
    cmdline_enabled: bool | None = None


# ---------------------------------------------------------------------------
# Reading events
# ---------------------------------------------------------------------------
def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except AttributeError:
        return False


def decode_output(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("oem", errors="replace")


def query_channel(channel: str, event_id: int, max_events: int) -> tuple[bool, str]:
    """Return (ok, text). text is the XML on success and the error message on failure."""
    cmd = ["wevtutil", "qe", channel, f"/q:*[System[(EventID={event_id})]]",
           "/f:xml", "/rd:true", f"/c:{max_events}"]
    result = subprocess.run(cmd, capture_output=True)
    if result.returncode != 0:
        return False, decode_output(result.stderr).strip()
    return True, decode_output(result.stdout)


def check_process_auditing() -> bool | None:
    """Is "Audit Process Creation" (Success) on? Asks the built-in auditpol tool."""
    try:
        result = subprocess.run(["auditpol", "/get", f"/subcategory:{PROCESS_AUDIT_GUID}", "/r"],
                                capture_output=True)
    except FileNotFoundError:
        return None
    for row in csv.reader(decode_output(result.stdout).splitlines()):
        if len(row) >= 5 and row[3].strip().upper() == PROCESS_AUDIT_GUID:
            setting = row[4].lower()
            if "no auditing" in setting:
                return False
            if "success" in setting:
                return True
    return None  # e.g. a non-English Windows - judged from the events instead


def check_cmdline_logging() -> bool | None:
    """Does 4688 include the command line? It is off by default."""
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, CMDLINE_REG_KEY) as key:
            value, _ = winreg.QueryValueEx(key, CMDLINE_REG_VALUE)
            return value == 1
    except FileNotFoundError:
        return False
    except OSError:
        return None


def load_live_logs(max_events: int) -> LiveLogs:
    ok, text = query_channel(SECURITY_CHANNEL, 4688, max_events)
    if not ok:
        raise RuntimeError(text)
    logs = LiveLogs(security_xml=text)
    # Sysmon is optional; if the channel does not exist it is simply not installed
    logs.sysmon_installed, sysmon_text = query_channel(SYSMON_CHANNEL, 1, max_events)
    logs.sysmon_xml = sysmon_text if logs.sysmon_installed else ""
    logs.audit_enabled = check_process_auditing()
    logs.cmdline_enabled = check_cmdline_logging()
    return logs


def parse_time(raw: str, tz: timezone | None) -> datetime:
    dt = datetime.strptime(raw[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    return dt.astimezone(tz)


def parse_pid(raw: str) -> int:
    raw = (raw or "").strip()
    try:
        return int(raw, 16) if raw.lower().startswith("0x") else int(raw)
    except ValueError:
        return 0


def split_account(raw: str) -> tuple[str, str]:
    """Sysmon writes the user as DOMAIN\\name."""
    domain, _, name = raw.rpartition("\\")
    return name, domain


def build_4688(time: datetime, v: dict[str, str]) -> ProcessEvent:
    # TargetUser* is set when the process runs as a different account than its creator
    target = v.get("TargetUserName", "")
    use_target = target not in ("", "-")
    return ProcessEvent(
        event_id=4688,
        time=time,
        user=target if use_target else v.get("SubjectUserName", ""),
        domain=v.get("TargetDomainName" if use_target else "SubjectDomainName", ""),
        user_sid=v.get("TargetUserSid" if use_target else "SubjectUserSid", ""),
        pid=parse_pid(v.get("NewProcessId", "")),
        parent_pid=parse_pid(v.get("ProcessId", "")),
        image=v.get("NewProcessName", ""),
        command_line=v.get("CommandLine", "").strip(),
        parent_image=v.get("ParentProcessName", ""),
        integrity=INTEGRITY_LEVELS.get(v.get("MandatoryLabel", ""), ""),
        elevation=ELEVATION_TYPES.get(v.get("TokenElevationType", ""), ""),
    )


def build_sysmon(time: datetime, v: dict[str, str]) -> ProcessEvent:
    user, domain = split_account(v.get("User", ""))
    return ProcessEvent(
        event_id=1,
        time=time,
        user=user,
        domain=domain,
        pid=parse_pid(v.get("ProcessId", "")),
        parent_pid=parse_pid(v.get("ParentProcessId", "")),
        image=v.get("Image", ""),
        command_line=v.get("CommandLine", "").strip(),
        parent_image=v.get("ParentImage", ""),
        parent_command_line=v.get("ParentCommandLine", "").strip(),
        integrity=v.get("IntegrityLevel", ""),
        hashes=v.get("Hashes", ""),
    )


def parse_events(xml_text: str, tz: timezone | None) -> list[ProcessEvent]:
    text = xml_text.strip()
    if not text:
        return []
    if "<Events>" not in text:
        text = f"<Events>{text}</Events>"
    root = ET.fromstring(text)

    events = []
    for ev in root.findall("e:Event", NS):
        system = ev.find("e:System", NS)
        event_id = int(system.find("e:EventID", NS).text)
        provider = system.find("e:Provider", NS)
        provider_name = (provider.get("Name", "") if provider is not None else "").lower()
        time = parse_time(system.find("e:TimeCreated", NS).get("SystemTime"), tz)
        values = {d.get("Name"): (d.text or "") for d in ev.findall("e:EventData/e:Data", NS)}
        if event_id == 4688:
            events.append(build_4688(time, values))
        elif event_id == 1 and "sysmon" in provider_name:
            events.append(build_sysmon(time, values))
    return events


def remove_duplicates(events: list[ProcessEvent]) -> tuple[list[ProcessEvent], int]:
    """If Sysmon also recorded a process, drop the 4688 copy (Sysmon has more detail)."""
    sysmon_seen = defaultdict(list)
    for e in events:
        if e.event_id == 1:
            sysmon_seen[(e.pid, e.image.lower())].append(e.time)
    kept = [e for e in events if e.event_id == 1 or not any(
        abs(e.time - t) <= DUPLICATE_WINDOW for t in sysmon_seen.get((e.pid, e.image.lower()), []))]
    return kept, len(events) - len(kept)


def is_noise(ev: ProcessEvent) -> bool:
    # conhost.exe starts with every console program; net.exe always starts net1.exe
    return ev.exe == "conhost.exe" or (ev.exe == "net1.exe" and ev.parent_exe == "net.exe")


def encoded_payload(command_line: str) -> str:
    """Return the Base64 after -enc / -EncodedCommand (any short form PowerShell accepts)."""
    tokens = command_line.split()
    for i, token in enumerate(tokens[:-1]):
        if token[:1] in "-/" and len(token) > 1:
            flag = token[1:].lower()
            if flag == "ec" or "encodedcommand".startswith(flag):
                return tokens[i + 1].strip("'\"")
    return ""


def decode_powershell(payload: str) -> str:
    """-EncodedCommand is Base64 of UTF-16LE text."""
    try:
        raw = base64.b64decode(payload + "=" * (-len(payload) % 4), validate=True)
        return raw.decode("utf-16-le")
    except (ValueError, UnicodeDecodeError):
        return ""


def enrich(ev: ProcessEvent) -> None:
    # Passwords typed in "net user NAME PASSWORD /add" are hidden once, here, so they never
    # reach the screen, the CSV or the JSON (the detections only need the name).
    ev.command_line = redact_secrets(ev.command_line)
    if ev.exe in POWERSHELL:
        payload = encoded_payload(ev.command_line)
        if payload:
            ev.decoded_command = decode_powershell(payload) or "(could not decode)"


# ---------------------------------------------------------------------------
# Detections
# ---------------------------------------------------------------------------
def shorten(text: str, limit: int = 150) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit - 3] + "..."


def redact_secrets(command_line: str) -> str:
    """Hide the password in "net user NAME PASSWORD /add" - reports get shared and screenshotted."""
    match = NET_USER_ADD_RE.search(command_line)
    if match and match.group(2) and match.group(2) != "*":
        return command_line[:match.start(2)] + "********" + command_line[match.end(2):]
    return command_line


def first_url_host(text: str) -> str:
    match = URL_RE.search(text)
    return match.group(0).split("/")[2] if match else ""


def process_alert(kind: str, severity: str, title: str, mitre: list[str],
                  ev: ProcessEvent, extra: list[str] | None = None) -> Alert:
    """An alert about a single process, with the details every analyst wants first."""
    details = [f"{fmt(ev.time)}  {ev.domain}\\{ev.user}  ({ev.log} {ev.event_id})",
               f"Process: {ev.image}",
               f"Command line: {shorten(ev.command_line) or '(not recorded)'}"]
    if ev.decoded_command:
        details.append(f"Decoded command: {shorten(ev.decoded_command)}")
    details.append(f"Parent: {ev.parent_image or 'unknown'}")
    details.extend(extra or [])
    return Alert(kind=kind, severity=severity, title=title, mitre=mitre, events=[ev],
                 source=first_url_host(ev.full_command), actor=ev.user, users=[ev.user],
                 details=details)


def detect_encoded_powershell(events: list[ProcessEvent]) -> list[Alert]:
    """Encoding hides what the command does - legitimate admins rarely need it."""
    return [process_alert("encoded_powershell", "HIGH",
                          f"Encoded PowerShell command by {ev.user}",
                          ["T1059.001", "T1027.010"], ev)
            for ev in events if ev.decoded_command]


def detect_powershell_download(events: list[ProcessEvent]) -> list[Alert]:
    """PowerShell pulling a script or file from the internet (checked in the decoded text too)."""
    alerts = []
    for ev in events:
        if ev.exe in POWERSHELL:
            match = DOWNLOAD_RE.search(ev.full_command)
            if match:
                alerts.append(process_alert(
                    "powershell_download", "HIGH", f"PowerShell download by {ev.user}",
                    ["T1059.001", "T1105"], ev, [f"Download method: {match.group(0)}"]))
    return alerts


def detect_suspicious_paths(events: list[ProcessEvent]) -> list[Alert]:
    """Programs installed properly live in Program Files or Windows, not in user folders."""
    alerts = []
    for ev in events:
        path = ev.image.lower()
        if any(allowed in path for allowed in ALLOWED_USER_PATHS):
            continue
        folder = next((label for marker, label in SUSPICIOUS_DIRS if marker in path), None)
        if folder:
            alerts.append(process_alert(
                "suspicious_path", "MEDIUM", f"Program started from {folder}: {ev.process_name}",
                ["T1204.002"], ev, [f"Folder type: {folder} (any user can write here)"]))
    return alerts


def detect_office_child(events: list[ProcessEvent]) -> list[Alert]:
    """A document that starts a shell usually means a malicious macro (phishing attachment)."""
    alerts = []
    for ev in events:
        app = OFFICE_APPS.get(ev.parent_exe)
        if app and ev.exe in SHELLS:
            extra = [f"Document: {shorten(ev.parent_command_line)}"] if ev.parent_command_line else []
            alerts.append(process_alert(
                "office_child_process", "CRITICAL", f"{app} started {ev.process_name}",
                ["T1566.001", "T1204.002"], ev, extra))
    return alerts


def lolbin_reason(ev: ProcessEvent) -> tuple[str, list[str]] | None:
    """Windows' own tools abused to download or run code ("living off the land")."""
    cmd = ev.command_line.lower()
    has_url = "http://" in cmd or "https://" in cmd
    if ev.exe == "certutil.exe":
        if re.search(r"[-/]urlcache", cmd) or (has_url and "-f" in cmd):
            return "certutil downloads a file from the internet", ["T1105"]
        if re.search(r"[-/]decode(?:hex)?\b", cmd):
            return "certutil decodes a hidden file", ["T1140"]
    elif ev.exe == "mshta.exe":
        if has_url or "javascript:" in cmd or "vbscript:" in cmd or USER_WRITABLE_RE.search(cmd):
            return "mshta runs an HTML application (script) from outside Windows", ["T1218.005"]
    elif ev.exe == "rundll32.exe":
        if has_url or "javascript:" in cmd or USER_WRITABLE_RE.search(cmd):
            return "rundll32 loads a DLL from a user folder", ["T1218.011"]
    elif ev.exe == "regsvr32.exe":
        if re.search(r"[-/]i:", cmd) and (has_url or "scrobj" in cmd) or USER_WRITABLE_RE.search(cmd):
            return "regsvr32 runs a remote script (Squiblydoo)", ["T1218.010"]
    return None


def detect_lolbins(events: list[ProcessEvent]) -> list[Alert]:
    alerts = []
    for ev in events:
        found = lolbin_reason(ev)
        if found:
            reason, mitre = found
            alerts.append(process_alert("lolbin", "HIGH", f"Suspicious {ev.process_name} use",
                                        mitre, ev, [f"Why: {reason}"]))
    return alerts


def classify_discovery(ev: ProcessEvent) -> tuple[str, str] | None:
    """Return (label, technique) if the process is a discovery ("who am I, where am I") command."""
    if ev.exe in DISCOVERY_PROGRAMS:
        return DISCOVERY_PROGRAMS[ev.exe]
    if ev.exe in ("net.exe", "net1.exe"):
        cmd = ev.command_line.lower()
        match = NET_SUBCOMMAND_RE.search(cmd)
        if match and match.group(1) in NET_DISCOVERY and not any(c in cmd for c in NET_CHANGES):
            return f"net {match.group(1)}", NET_DISCOVERY[match.group(1)]
    return None


def detect_recon_burst(events: list[ProcessEvent]) -> list[Alert]:
    """Several discovery commands back to back: someone is getting to know the machine."""
    by_user = defaultdict(list)
    for ev in events:
        found = classify_discovery(ev)
        if found:
            by_user[ev.user.lower()].append((ev, *found))

    alerts = []
    for items in by_user.values():
        start, best = 0, []
        for end in range(len(items)):
            while items[end][0].time - items[start][0].time > RECON_WINDOW:
                start += 1
            window = items[start:end + 1]
            if len({label for _, label, _ in window}) > len({label for _, label, _ in best}):
                best = window
        labels = sorted({label for _, label, _ in best})
        if len(labels) >= RECON_MIN_COMMANDS:
            evs = [e for e, _, _ in best]
            user = evs[0].user
            alerts.append(Alert(
                kind="recon_burst",
                severity="MEDIUM",
                title=f"Discovery commands in a row by {user}",
                mitre=sorted({technique for _, _, technique in best}),
                events=evs,
                actor=user,
                users=[user],
                details=[
                    f"{len(labels)} different discovery commands in "
                    f"{format_duration(evs[-1].time - evs[0].time)} "
                    f"({fmt(evs[0].time)} -> {fmt(evs[-1].time)})",
                    *(f"  {fmt(e.time)}  {shorten(e.command_line or e.process_name, 90)}"
                      for e in evs),
                ],
            ))
    return alerts


def detect_recovery_deletion(events: list[ProcessEvent]) -> list[Alert]:
    """Deleting shadow copies is one of the last steps before ransomware encrypts files."""
    alerts = []
    for ev in events:
        for exe, pattern in RECOVERY_KILLERS:
            if ev.exe == exe and pattern.search(ev.command_line):
                alerts.append(process_alert(
                    "shadow_copy_delete", "CRITICAL", f"Backups / shadow copies deleted by {ev.user}",
                    ["T1490"], ev, ["Action: isolate the machine now - this often comes right "
                                    "before ransomware encrypts files"]))
                break
    return alerts


def account_name(raw: str) -> str:
    """'"WS-01\\bob"' -> 'bob' (the name as typed, without quotes or a domain prefix)."""
    return raw.strip('"').split("\\")[-1]


def detect_account_changes(events: list[ProcessEvent]) -> list[Alert]:
    """Accounts created or made administrator from the command line.

    A brand-new account that becomes an administrator within minutes is the classic
    "leave a back door" move, so it is one CRITICAL alert instead of two small ones.
    """
    creations, admin_adds, enables = [], [], []   # (event, account name as typed)
    for ev in events:
        if ev.exe not in ("net.exe", "net1.exe"):
            continue
        if match := NET_USER_ADD_RE.search(ev.command_line):
            creations.append((ev, account_name(match.group(1))))
        elif match := NET_GROUP_ADD_RE.search(ev.command_line):
            if account_name(match.group(1)).lower() in ADMIN_GROUP_NAMES:
                admin_adds.append((ev, account_name(match.group(2))))
        elif match := NET_USER_ENABLE_RE.search(ev.command_line):
            enables.append((ev, account_name(match.group(1))))

    def create_technique(ev: ProcessEvent) -> str:
        return "T1136.002" if "/domain" in ev.command_line.lower() else "T1136.001"

    alerts, matched = [], set()
    for add, member in admin_adds:
        creation = next((c for c, name in creations if name.lower() == member.lower()
                         and timedelta(0) <= add.time - c.time <= NEW_ADMIN_WINDOW), None)
        if creation:
            matched.add(id(creation))
            enabled = [e for e, name in enables if name.lower() == member.lower()
                       and creation.time <= e.time <= add.time]
            alerts.append(Alert(
                kind="new_admin_account",
                severity="CRITICAL",
                title=f"New account made administrator: {member}",
                mitre=[create_technique(creation), "T1098.007"],
                events=[creation, *enabled, add],
                actor=add.user,
                users=[member],
                details=[
                    f"Created by {creation.user} at {fmt(creation.time)}: "
                    f"{shorten(creation.command_line, 100)}",
                    f"Added to Administrators by {add.user} at {fmt(add.time)} "
                    f"({format_duration(add.time - creation.time)} later): "
                    f"{shorten(add.command_line, 100)}",
                    f"Parent: {add.parent_image or 'unknown'}",
                ],
            ))
        else:
            alerts.append(Alert(
                kind="admin_group_add",
                severity="HIGH",
                title=f"Account added to Administrators: {member}",
                mitre=["T1098.007"],
                events=[add],
                actor=add.user,
                users=[member],
                details=[
                    f"{fmt(add.time)}  {add.domain}\\{add.user}  ({add.log} {add.event_id})",
                    f"Command line: {shorten(add.command_line)}",
                    f"Parent: {add.parent_image or 'unknown'}",
                ],
            ))

    for creation, name in creations:
        if id(creation) not in matched:
            alerts.append(Alert(
                kind="account_created",
                severity="MEDIUM",
                title=f"Account created from the command line: {name}",
                mitre=[create_technique(creation)],
                events=[creation],
                actor=creation.user,
                users=[name],
                details=[
                    f"{fmt(creation.time)}  {creation.domain}\\{creation.user}  "
                    f"({creation.log} {creation.event_id})",
                    f"Command line: {shorten(creation.command_line)}",
                    f"Parent: {creation.parent_image or 'unknown'}",
                ],
            ))
    return alerts


def run_detections(events: list[ProcessEvent]) -> list[Alert]:
    alerts = (detect_recon_burst(events)
              + detect_account_changes(events)
              + detect_office_child(events)
              + detect_encoded_powershell(events)
              + detect_powershell_download(events)
              + detect_lolbins(events)
              + detect_suspicious_paths(events)
              + detect_recovery_deletion(events))
    alerts.sort(key=lambda a: a.time)  # stable: same-time alerts keep the order above
    return alerts


def apply_alerts(alerts: list[Alert]) -> None:
    for number, alert in enumerate(alerts, start=1):
        alert.id = number
        for ev in alert.events:
            ev.alert_ids.append(number)
            if STATUS_RANK[alert.status] > STATUS_RANK[ev.status]:
                ev.status = alert.status


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------
def fmt(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def format_duration(td: timedelta) -> str:
    seconds = int(td.total_seconds())
    return f"{seconds}s" if seconds < 60 else f"{seconds // 60}m {seconds % 60}s"


def describe_mitre(technique: str) -> str:
    return f"{technique} {MITRE_TECHNIQUES.get(technique, '')}".strip()


def print_top(title: str, counter: Counter, limit: int = 5) -> None:
    print(f"\n{title}")
    print("-" * len(title))
    if not counter:
        print("  (none)")
    for name, count in counter.most_common(limit):
        print(f"  {count:>5}  {name}")


def print_report(events: list[ProcessEvent], alerts: list[Alert], label: str,
                 noise: int, duplicates: int) -> None:
    line = "=" * 64
    print(line)
    print("  PROCESS CREATION ANALYSIS REPORT")
    print(f"  Source: {label}")
    print(line)

    if not events:
        print("\nNo process-creation events found.")
        return

    statuses = Counter(e.status for e in events)
    logs = Counter(e.log for e in events)
    print(f"Period:           {fmt(events[0].time)}  ->  {fmt(events[-1].time)}")
    print(f"Events analyzed:  {len(events)}  (Security {logs['Security']} | Sysmon {logs['Sysmon']})")
    print(f"Filtered out:     {noise} noise (conhost, net1) | {duplicates} duplicates "
          f"(same process in both logs)")
    print(f"Event status:     normal {statuses['normal']} | attention {statuses['attention']} "
          f"| critical {statuses['critical']}")

    print_top("Top processes", Counter(e.process_name for e in events))
    print_top("Top users", Counter(f"{e.domain}\\{e.user}" for e in events))
    print_top("Top parent -> child",
              Counter(f"{e.parent_name or '?'} -> {e.process_name}" for e in events))

    print(f"\n{line}")
    print(f"  ALERTS: {len(alerts)}")
    print(line)
    if not alerts:
        print("  No suspicious patterns found.")
    for alert in alerts:
        print(f"\n[{alert.severity}] {alert.title}")
        for detail in alert.details:
            print(f"    {detail}")
        print(f"    MITRE ATT&CK: {', '.join(describe_mitre(t) for t in alert.mitre)}")


def print_setup_help(logs: LiveLogs, events: list[ProcessEvent]) -> None:
    """Explain what is missing on this machine and how to turn it on."""
    security = [e for e in events if e.event_id == 4688]
    audit_off = logs.audit_enabled is False or (logs.audit_enabled is None and not security)
    cmdline_off = logs.cmdline_enabled is False or (
        logs.cmdline_enabled is None and security and not any(e.command_line for e in security))
    # Logging can be on now but only for new events - say so when the log has no command lines yet
    no_cmdlines_yet = bool(security) and not any(e.command_line for e in security) and not cmdline_off

    if not (audit_off or cmdline_off or no_cmdlines_yet or not logs.sysmon_installed):
        return
    print("\n" + "=" * 64)
    print("  LOGGING SETUP")
    print("=" * 64)
    if audit_off:
        print("\n[!] Process creation auditing (event 4688) is OFF, so Windows does not record")
        print("    which programs start. Turn it on (Administrator command prompt):")
        print(f"      auditpol /set /subcategory:{PROCESS_AUDIT_GUID} /success:enable")
        print("    Or in gpedit.msc: Computer Configuration > Windows Settings > Security Settings")
        print("      > Advanced Audit Policy Configuration > Detailed Tracking > Audit Process Creation")
    if cmdline_off:
        print("\n[!] Command-line logging is OFF, so 4688 shows the program but not its arguments.")
        print("    Most detections need the command line. Turn it on:")
        print(f'      reg add "HKLM\\{CMDLINE_REG_KEY}" /v {CMDLINE_REG_VALUE} /t REG_DWORD /d 1 /f')
        print("    Or in gpedit.msc: Computer Configuration > Administrative Templates > System")
        print("      > Audit Process Creation > Include command line in process creation events")
    if no_cmdlines_yet:
        print("\n[i] Command-line logging is on, but the events found have no command line.")
        print("    It only applies to processes started after it was enabled.")
    if audit_off or cmdline_off:
        print("\n    Only programs started AFTER the change are recorded. Run the analyzer again later.")
    if not logs.sysmon_installed:
        print("\n[i] Sysmon is not installed (optional). It adds file hashes and the parent's command")
        print("    line. Free from Microsoft Sysinternals: https://learn.microsoft.com/sysinternals/"
              "downloads/sysmon")


def export_csv(events: list[ProcessEvent], mode: str) -> Path:
    OUTPUT_DIR.mkdir(exist_ok=True)
    path = OUTPUT_DIR / f"{mode}_report.csv"
    with path.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow(["time", "log", "event_id", "status", "user", "domain", "process",
                         "command_line", "decoded_command", "parent", "pid", "parent_pid",
                         "integrity", "elevation"])
        for e in events:
            writer.writerow([fmt(e.time), e.log, e.event_id, e.status, e.user, e.domain, e.image,
                             e.command_line, e.decoded_command, e.parent_image, e.pid,
                             e.parent_pid, e.integrity, e.elevation])
    return path


def mitre_url(technique: str) -> str:
    return f"https://attack.mitre.org/techniques/{technique.replace('.', '/')}/"


def build_results(events: list[ProcessEvent], alerts: list[Alert], mode: str) -> dict:
    """Same top-level shape as login-analyzer; the event fields are process-specific."""
    return {
        "schema_version": 1,
        "source": mode,
        "period": {
            "start": events[0].time.isoformat() if events else None,
            "end": events[-1].time.isoformat() if events else None,
        },
        "summary": {
            "events": len(events),
            "alerts": len(alerts),
            "events_by_status": {s: sum(e.status == s for e in events) for s in STATUS_RANK},
            "alerts_by_status": {s: sum(a.status == s for a in alerts) for s in STATUS_RANK},
        },
        "events": [{
            "id": e.index,
            "event_id": e.event_id,
            "log": e.log,
            "name": e.name,
            "category": "process",
            "status": e.status,
            "time": e.time.isoformat(),
            "user": e.user,
            "domain": e.domain,
            "process": e.image,
            "process_name": e.process_name,
            "command_line": e.command_line,
            "decoded_command": e.decoded_command,
            "parent": e.parent_image,
            "parent_name": e.parent_name,
            "parent_command_line": e.parent_command_line,
            "pid": e.pid,
            "parent_pid": e.parent_pid,
            "integrity": e.integrity,
            "elevation": e.elevation,
            "hashes": e.hashes,
            "alert_ids": e.alert_ids,
        } for e in events],
        "alerts": [{
            "id": a.id,
            "kind": a.kind,
            "severity": a.severity,
            "status": a.status,
            "title": a.title,
            "time": a.time.isoformat(),
            "time_end": a.time_end.isoformat(),
            "duration_seconds": int((a.time_end - a.time).total_seconds()),
            "source": a.source,
            "actor": a.actor,
            "users": a.users,
            "count": len(a.events),
            "mitre": [{"id": t, "name": MITRE_TECHNIQUES.get(t, ""), "url": mitre_url(t)}
                      for t in a.mitre],
            "event_ids": [e.index for e in a.events],
            "details": a.details,
        } for a in alerts],
    }


def export_json(results: dict, mode: str) -> Path:
    """Demo results go to the dashboard; real results stay in the git-ignored output/ folder."""
    path = SAMPLE_JSON if mode == "sample" else LIVE_JSON
    # Safety net: data from the real machine must never reach the published dashboard
    if mode != "sample" and DASHBOARD_DIR in path.resolve().parents:
        raise RuntimeError("refusing to write live data into the dashboard folder")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze Windows process-creation events.")
    parser.add_argument("--sample", action="store_true",
                        help="use sample_events.xml instead of the live logs")
    parser.add_argument("--max", type=int, default=5000,
                        help="max events to read from each live log (default: 5000)")
    parser.add_argument("--export-json", action="store_true",
                        help="also save the results as JSON (demo data -> dashboard/data/, "
                             "live data -> output/)")
    args = parser.parse_args()

    live_logs = None
    if not args.sample and not is_admin():
        print("[!] Reading the Windows Security log needs Administrator rights.")
        print("    Run PyCharm (or the terminal) as Administrator to analyze this machine.")
        print("    Using the demo data for now.\n")
    elif not args.sample:
        try:
            live_logs = load_live_logs(args.max)
        except RuntimeError as err:
            print(f"[!] Could not read the Security log: {err}")
            return 1

    if live_logs:
        mode, label, tz = "live", "Live logs (Security 4688" + (
            " + Sysmon 1)" if live_logs.sysmon_installed else ")"), None
        raw = parse_events(live_logs.security_xml, tz) + parse_events(live_logs.sysmon_xml, tz)
    else:
        mode, label, tz = "sample", "sample_events.xml (demo data)", SAMPLE_TZ
        raw = parse_events(SAMPLE_FILE.read_text(encoding="utf-8"), tz)

    raw.sort(key=lambda e: e.time)
    unique, duplicates = remove_duplicates(raw)
    events = [e for e in unique if not is_noise(e)]
    noise = len(unique) - len(events)
    for index, ev in enumerate(events):
        ev.index = index
        enrich(ev)

    alerts = run_detections(events)
    apply_alerts(alerts)
    print_report(events, alerts, label, noise, duplicates)
    if live_logs:
        print_setup_help(live_logs, raw)

    csv_path = export_csv(events, mode)
    print(f"\nFull event list saved to: {csv_path.relative_to(BASE_DIR)}")
    if args.export_json:
        json_path = export_json(build_results(events, alerts, mode), mode)
        print(f"JSON results saved to:    {json_path.relative_to(BASE_DIR)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
