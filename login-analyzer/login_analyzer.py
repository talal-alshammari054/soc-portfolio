"""
Login Attempt Analyzer

Reads the Windows Security event log and analyzes logon and account-management
events the way a SOC L1 analyst would.

Events read:
  4624  Successful logon                  4720  User account created
  4625  Failed logon                      4722  User account enabled
  4634  Logoff                            4725  User account disabled
  4648  Logon with explicit credentials   4726  User account deleted
  4672  Admin logon (special privileges)  4732  Member added to a local group
  4740  User account locked out           4767  User account unlocked
  1102  Security log cleared

Detections (MITRE ATT&CK):
  Brute force ........................... T1110.001
  Successful logon after failures ....... T1078
  Password spraying ..................... T1110.003
  Off-hours logon (00:00-05:00) ......... T1078
  Account added to Administrators ....... T1098.007
  New account made administrator ........ T1136.001 + T1098.007
  Security log cleared .................. T1070.001

Usage:
  python login_analyzer.py            # live Security log (needs Administrator)
  python login_analyzer.py --sample   # bundled demo data (sample_events.xml)
  add --export-json to also save the results as JSON:
    demo data -> dashboard/data/sample_results.json   (used by the dashboard)
    live data -> output/live_results.json             (git-ignored, never published)
"""

import argparse
import csv
import ctypes
import json
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

# ---------------------------------------------------------------------------
# Detection settings - tweak them and see how the results change
# ---------------------------------------------------------------------------
BRUTE_FORCE_THRESHOLD = 5                    # failed logons from one source...
BRUTE_FORCE_WINDOW = timedelta(minutes=10)   # ...within this time window
SUCCESS_AFTER_FAILURES_MIN = 3               # failures before a success that make it suspicious
SPRAY_MIN_ACCOUNTS = 4                       # different accounts tried from one source...
SPRAY_WINDOW = timedelta(minutes=30)         # ...within this time window
OFF_HOURS = (0, 5)                           # 00:00-04:59 local time
OFF_HOURS_LOGON_TYPES = {"2", "10", "11"}    # keyboard, RDP, cached - a person, not a service
NEW_ADMIN_WINDOW = timedelta(minutes=30)     # account created -> added to Administrators

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
SAMPLE_FILE = BASE_DIR / "sample_events.xml"
# Everything written to output/ may contain real usernames, hostnames and IPs.
# The folder is git-ignored and must never be committed.
OUTPUT_DIR = BASE_DIR / "output"
# The dashboard is committed and published, so it may only ever read demo results.
DASHBOARD_DIR = BASE_DIR / "dashboard"
SAMPLE_JSON = DASHBOARD_DIR / "data" / "sample_results.json"
LIVE_JSON = OUTPUT_DIR / "live_results.json"

# Demo timestamps are stored in UTC (like real Windows events) and shown in
# Saudi time (UTC+3), so the demo gives the same result on every machine.
SAMPLE_TZ = timezone(timedelta(hours=3))

# Every Windows event in XML uses this namespace
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

# ---------------------------------------------------------------------------
# Event catalogue: id -> (name, category, default status)
# Status levels: normal / attention / critical
# ---------------------------------------------------------------------------
EVENT_TYPES = {
    4624: ("Successful logon", "logon", "normal"),
    4625: ("Failed logon", "logon", "attention"),
    4634: ("Logoff", "logon", "normal"),
    4648: ("Logon with explicit credentials", "logon", "attention"),
    4672: ("Admin logon (special privileges)", "logon", "normal"),
    4720: ("User account created", "account", "attention"),
    4722: ("User account enabled", "account", "attention"),
    4725: ("User account disabled", "account", "attention"),
    4726: ("User account deleted", "account", "attention"),
    4732: ("Member added to a local group", "group", "critical"),
    4740: ("User account locked out", "account", "attention"),
    4767: ("User account unlocked", "account", "normal"),
    1102: ("Security log cleared", "audit", "critical"),
}
STATUS_RANK = {"normal": 0, "attention": 1, "critical": 2}
ADMINS_GROUP_SID = "S-1-5-32-544"   # well-known SID of the local Administrators group
NULL_SID = "S-1-0-0"

MITRE_TECHNIQUES = {
    "T1078": "Valid Accounts",
    "T1110.001": "Brute Force: Password Guessing",
    "T1110.003": "Brute Force: Password Spraying",
    "T1098.007": "Account Manipulation: Additional Local or Domain Groups",
    "T1136.001": "Create Account: Local Account",
    "T1070.001": "Indicator Removal: Clear Windows Event Logs",
}

# LogonType tells you HOW someone logged on - key information in an investigation
LOGON_TYPES = {
    "2": "Interactive (keyboard)",
    "3": "Network (SMB, shared folder)",
    "4": "Batch (scheduled task)",
    "5": "Service",
    "7": "Unlock",
    "8": "NetworkCleartext",
    "9": "NewCredentials (runas)",
    "10": "RemoteInteractive (RDP)",
    "11": "CachedInteractive",
}

# SubStatus tells you WHY a logon failed
FAILURE_REASONS = {
    "0xc000006a": "Wrong password",
    "0xc0000064": "Username does not exist",
    "0xc0000234": "Account locked out",
    "0xc0000072": "Account disabled",
    "0xc000006f": "Outside allowed hours",
    "0xc0000070": "Workstation not allowed",
    "0xc0000071": "Password expired",
    "0xc0000193": "Account expired",
    "0xc000015b": "Logon type not granted",
    "0xc000006d": "Bad username or password",
}

# Built-in accounts that log on and off constantly and only add noise
NOISE_USERS = {"system", "local service", "network service", "anonymous logon", "-", ""}


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------
@dataclass
class SecurityEvent:
    event_id: int
    time: datetime
    user: str = ""            # the account the event is about
    user_sid: str = ""
    domain: str = ""
    actor: str = ""           # the account that performed the action
    source_ip: str = "local"
    workstation: str = ""
    logon_type: str = ""
    failure_code: str = ""    # 4625 only
    group: str = ""           # 4732 only
    group_sid: str = ""       # 4732 only
    target_server: str = ""   # 4648 only
    status: str = "normal"
    alert_ids: list[int] = field(default_factory=list)
    index: int = 0

    @property
    def name(self) -> str:
        return EVENT_TYPES[self.event_id][0]

    @property
    def category(self) -> str:
        return EVENT_TYPES[self.event_id][1]

    @property
    def is_admin_group(self) -> bool:
        return self.event_id == 4732 and (
            self.group_sid == ADMINS_GROUP_SID or self.group.lower() == "administrators")


@dataclass
class Alert:
    kind: str                 # machine-readable type, e.g. "brute_force"
    severity: str             # CRITICAL / HIGH / MEDIUM
    title: str
    mitre: list[str]
    events: list[SecurityEvent]
    source: str = ""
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


# ---------------------------------------------------------------------------
# Reading events
# ---------------------------------------------------------------------------
def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except AttributeError:  # not Windows
        return False


def decode_output(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("oem", errors="replace")


def load_live_events(max_events: int) -> str:
    """Pull the supported events from the Security log with the built-in wevtutil tool."""
    query = " or ".join(f"EventID={event_id}" for event_id in EVENT_TYPES)
    cmd = [
        "wevtutil", "qe", "Security",
        f"/q:*[System[({query})]]",
        "/f:xml",       # XML output
        "/rd:true",     # newest first
        f"/c:{max_events}",
    ]
    result = subprocess.run(cmd, capture_output=True)
    if result.returncode != 0:
        raise RuntimeError(decode_output(result.stderr).strip())
    return decode_output(result.stdout)


def parse_time(raw: str, tz: timezone | None) -> datetime:
    # e.g. 2026-12-18T07:02:11.1234567Z -> converted to tz (None = this machine's time zone)
    dt = datetime.strptime(raw[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    return dt.astimezone(tz)


def normalize_source(ip: str) -> str:
    return "local" if ip in ("", "-", "::1", "127.0.0.1") else ip


def event_fields(ev: ET.Element) -> dict[str, str]:
    """Collect named fields from EventData, plus UserData (used by event 1102)."""
    values = {d.get("Name"): (d.text or "") for d in ev.findall("e:EventData/e:Data", NS)}
    user_data = ev.find("e:UserData", NS)
    if user_data is not None:
        for element in user_data.iter():
            if len(element) == 0:  # leaf element, e.g. <SubjectUserName>
                values[element.tag.split("}")[-1]] = element.text or ""
    return values


def build_event(event_id: int, time: datetime, v: dict[str, str]) -> SecurityEvent:
    ev = SecurityEvent(
        event_id=event_id,
        time=time,
        user=v.get("TargetUserName", ""),
        user_sid=v.get("TargetUserSid") or v.get("TargetSid", ""),
        domain=v.get("TargetDomainName", ""),
        actor=v.get("SubjectUserName", ""),
        source_ip=normalize_source(v.get("IpAddress", "")),
        workstation=v.get("WorkstationName", ""),
        logon_type=v.get("LogonType", ""),
    )
    if event_id == 4625:
        code = v.get("SubStatus", "")
        if code in ("", "0x0"):
            code = v.get("Status", "")
        ev.failure_code = code.lower()
    elif event_id in (4672, 1102):
        # These events describe the subject itself
        ev.user = v.get("SubjectUserName", "")
        ev.user_sid = v.get("SubjectUserSid", "")
        ev.domain = v.get("SubjectDomainName", "")
    elif event_id == 4732:
        # TargetUserName is the GROUP here; the member is usually only a SID
        ev.group, ev.group_sid = v.get("TargetUserName", ""), v.get("TargetSid", "")
        ev.user_sid = v.get("MemberSid", "")
        member = v.get("MemberName", "")
        ev.user = "" if member in ("", "-") else member
    elif event_id == 4648:
        ev.target_server = v.get("TargetServerName", "")
    return ev


def parse_events(xml_text: str, tz: timezone | None) -> list[SecurityEvent]:
    text = xml_text.strip()
    if not text:
        return []
    # wevtutil prints events back to back without a root element, so wrap them
    if "<Events>" not in text:
        text = f"<Events>{text}</Events>"
    root = ET.fromstring(text)

    events = []
    for ev in root.findall("e:Event", NS):
        system = ev.find("e:System", NS)
        event_id = int(system.find("e:EventID", NS).text)
        if event_id not in EVENT_TYPES:
            continue
        time = parse_time(system.find("e:TimeCreated", NS).get("SystemTime"), tz)
        events.append(build_event(event_id, time, event_fields(ev)))
    return events


def resolve_member_names(events: list[SecurityEvent]) -> None:
    """4732 usually names the new member only by SID - look the name up from other events."""
    names = {e.user_sid: e.user for e in events
             if e.user_sid and e.user_sid != NULL_SID and e.user and e.event_id != 4732}
    for e in events:
        if e.event_id == 4732 and not e.user:
            e.user = names.get(e.user_sid, e.user_sid or "unknown")


def is_noise(ev: SecurityEvent) -> bool:
    user = ev.user.lower()
    if user.endswith("$"):  # computer accounts
        return True
    if ev.event_id in (4624, 4634, 4648, 4672):
        if user in NOISE_USERS or user.startswith(("dwm-", "umfd-")):
            return True
        if ev.logon_type == "5":  # services log on all the time
            return True
    if ev.event_id == 4648 and ev.actor.lower().endswith("$"):
        return True
    return False


def base_status(ev: SecurityEvent) -> str:
    if ev.event_id == 4732 and not ev.is_admin_group:
        return "attention"  # added to a non-admin group
    return EVENT_TYPES[ev.event_id][2]


# ---------------------------------------------------------------------------
# Detections
# ---------------------------------------------------------------------------
def detect_brute_force(failures: list[SecurityEvent]) -> list[Alert]:
    """Sliding window: the most failed logons from one source within BRUTE_FORCE_WINDOW."""
    by_source = defaultdict(list)
    for ev in failures:
        by_source[ev.source_ip].append(ev)

    alerts = []
    for source, evs in by_source.items():
        start = 0
        best: list[SecurityEvent] = []
        for end in range(len(evs)):
            while evs[end].time - evs[start].time > BRUTE_FORCE_WINDOW:
                start += 1
            if end - start + 1 > len(best):
                best = evs[start:end + 1]

        if len(best) >= BRUTE_FORCE_THRESHOLD:
            users = sorted({e.user for e in best}, key=str.lower)
            alerts.append(Alert(
                kind="brute_force",
                severity="HIGH",
                title=f"Possible brute force from {source}",
                mitre=["T1110.001"],
                events=best,
                source=source,
                users=users,
                details=[
                    f"{len(best)} failed logons in {format_duration(best[-1].time - best[0].time)} "
                    f"({fmt(best[0].time)} -> {fmt(best[-1].time)})",
                    f"Accounts tried: {', '.join(users)}",
                    f"Logon type: {describe_logon_type(best[0].logon_type)}",
                ],
            ))
    return alerts


def detect_success_after_failures(failures: list[SecurityEvent],
                                  successes: list[SecurityEvent]) -> list[Alert]:
    """A successful logon right after repeated failures may mean the password was guessed."""
    fails_by_user = defaultdict(list)
    for ev in failures:
        fails_by_user[ev.user.lower()].append(ev)

    alerts, seen = [], set()
    for ok in successes:
        key = ok.user.lower()
        if key in seen:
            continue
        prior = [f for f in fails_by_user.get(key, [])
                 if timedelta(0) <= ok.time - f.time <= BRUTE_FORCE_WINDOW]
        if len(prior) >= SUCCESS_AFTER_FAILURES_MIN:
            seen.add(key)
            sources = sorted({f.source_ip for f in prior})
            alerts.append(Alert(
                kind="success_after_failures",
                severity="CRITICAL",
                title=f"Successful logon after {len(prior)} failures: {ok.user}",
                mitre=["T1078"],
                events=prior + [ok],
                source=ok.source_ip,
                users=[ok.user],
                details=[
                    f"Success at {fmt(ok.time)} from {ok.source_ip} "
                    f"({describe_logon_type(ok.logon_type)})",
                    f"Failures came from: {', '.join(sources)}",
                    "Action: verify with the account owner, reset password, check what the session did",
                ],
            ))
    return alerts


def detect_password_spraying(failures: list[SecurityEvent]) -> list[Alert]:
    """One source trying few passwords on MANY accounts - slow enough to avoid lockouts."""
    by_source = defaultdict(list)
    for ev in failures:
        by_source[ev.source_ip].append(ev)

    alerts = []
    for source, evs in by_source.items():
        start, best, best_accounts = 0, [], 0
        for end in range(len(evs)):
            while evs[end].time - evs[start].time > SPRAY_WINDOW:
                start += 1
            window = evs[start:end + 1]
            accounts = len({e.user.lower() for e in window})
            if accounts > best_accounts:
                best, best_accounts = window, accounts

        if best_accounts >= SPRAY_MIN_ACCOUNTS:
            users = sorted({e.user for e in best}, key=str.lower)
            alerts.append(Alert(
                kind="password_spraying",
                severity="HIGH",
                title=f"Possible password spraying from {source}",
                mitre=["T1110.003"],
                events=best,
                source=source,
                users=users,
                details=[
                    f"{len(users)} different accounts tried in "
                    f"{format_duration(best[-1].time - best[0].time)} "
                    f"({fmt(best[0].time)} -> {fmt(best[-1].time)})",
                    f"Accounts tried: {', '.join(users)}",
                ],
            ))
    return alerts


def detect_off_hours_logons(successes: list[SecurityEvent]) -> list[Alert]:
    """A person logging on in the middle of the night (local time of the analyzed log)."""
    alerts = []
    for ev in successes:
        if ev.logon_type in OFF_HOURS_LOGON_TYPES and OFF_HOURS[0] <= ev.time.hour < OFF_HOURS[1]:
            alerts.append(Alert(
                kind="off_hours_logon",
                severity="MEDIUM",
                title=f"Off-hours logon: {ev.user} at {ev.time:%H:%M}",
                mitre=["T1078"],
                events=[ev],
                source=ev.source_ip,
                users=[ev.user],
                details=[
                    f"Logon at {fmt(ev.time)} from {ev.source_ip} "
                    f"({describe_logon_type(ev.logon_type)})",
                    f"Allowed window starts at {OFF_HOURS[1]:02d}:00",
                ],
            ))
    return alerts


def detect_admin_group_changes(events: list[SecurityEvent]) -> list[Alert]:
    """Members added to Administrators - and the worse case: a brand-new account made admin."""
    created = [e for e in events if e.event_id == 4720]
    alerts = []
    for added in (e for e in events if e.event_id == 4732 and e.is_admin_group):
        creation = next((c for c in created
                         if (c.user_sid and c.user_sid == added.user_sid)
                         or c.user.lower() == added.user.lower()), None)
        if creation and timedelta(0) <= added.time - creation.time <= NEW_ADMIN_WINDOW:
            # Include the "account enabled" step if it happened in between
            enabled = [e for e in events if e.event_id == 4722 and e.user_sid == creation.user_sid
                       and creation.time <= e.time <= added.time]
            alerts.append(Alert(
                kind="new_admin_account",
                severity="CRITICAL",
                title=f"New account made administrator: {added.user}",
                mitre=["T1136.001", "T1098.007"],
                events=[creation, *enabled, added],
                actor=added.actor,
                users=[added.user],
                details=[
                    f"Created by {creation.actor} at {fmt(creation.time)}",
                    f"Added to {added.group} by {added.actor} at {fmt(added.time)} "
                    f"({format_duration(added.time - creation.time)} later)",
                ],
            ))
        else:
            alerts.append(Alert(
                kind="admin_group_add",
                severity="HIGH",
                title=f"Account added to {added.group}: {added.user}",
                mitre=["T1098.007"],
                events=[added],
                actor=added.actor,
                users=[added.user],
                details=[f"Added by {added.actor} at {fmt(added.time)}"],
            ))
    return alerts


def detect_log_cleared(events: list[SecurityEvent]) -> list[Alert]:
    """Clearing the Security log is rare in normal work and a classic way to hide tracks."""
    return [Alert(
        kind="log_cleared",
        severity="CRITICAL",
        title=f"Security log cleared by {ev.user}",
        mitre=["T1070.001"],
        events=[ev],
        actor=ev.user,
        users=[ev.user],
        details=[f"Cleared at {fmt(ev.time)} by {ev.domain}\\{ev.user}"],
    ) for ev in events if ev.event_id == 1102]


def run_detections(events: list[SecurityEvent]) -> list[Alert]:
    failures = [e for e in events if e.event_id == 4625]
    successes = [e for e in events if e.event_id == 4624]
    alerts = (detect_brute_force(failures)
              + detect_success_after_failures(failures, successes)
              + detect_password_spraying(failures)
              + detect_off_hours_logons(successes)
              + detect_admin_group_changes(events)
              + detect_log_cleared(events))
    alerts.sort(key=lambda a: a.time)
    return alerts


def apply_alerts(alerts: list[Alert]) -> None:
    """Number the alerts and raise the status of every event that belongs to one."""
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


def describe_logon_type(code: str) -> str:
    return f"{code} - {LOGON_TYPES.get(code, 'Other')}" if code else ""


def describe_reason(code: str) -> str:
    return FAILURE_REASONS.get(code, f"Other ({code or 'unknown'})")


def describe_mitre(technique: str) -> str:
    return f"{technique} {MITRE_TECHNIQUES.get(technique, '')}".strip()


def print_top(title: str, counter: Counter, limit: int = 5) -> None:
    print(f"\n{title}")
    print("-" * len(title))
    if not counter:
        print("  (none)")
    for name, count in counter.most_common(limit):
        print(f"  {count:>5}  {name}")


def print_report(events: list[SecurityEvent], alerts: list[Alert], source_label: str) -> None:
    line = "=" * 64
    print(line)
    print("  SECURITY EVENT ANALYSIS REPORT")
    print(f"  Source: {source_label}")
    print(line)

    if not events:
        print("\nNo supported events found.")
        return

    statuses = Counter(e.status for e in events)
    print(f"Period:           {fmt(events[0].time)}  ->  {fmt(events[-1].time)}")
    print(f"Events analyzed:  {len(events)}  (system/service noise filtered)")
    print(f"Event status:     normal {statuses['normal']} | attention {statuses['attention']} "
          f"| critical {statuses['critical']}")

    print_top("Events by type",
              Counter(f"{e.event_id}  {e.name}" for e in events), limit=len(EVENT_TYPES))

    failures = [e for e in events if e.event_id == 4625]
    print_top("Top targeted accounts (failed logons)", Counter(e.user for e in failures))
    print_top("Top sources (failed logons)", Counter(e.source_ip for e in failures))
    print_top("Failure reasons", Counter(describe_reason(e.failure_code) for e in failures))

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


def export_csv(events: list[SecurityEvent], mode: str) -> Path:
    OUTPUT_DIR.mkdir(exist_ok=True)
    path = OUTPUT_DIR / f"{mode}_report.csv"
    with path.open("w", newline="", encoding="utf-8-sig") as f:  # utf-8-sig so Excel reads Arabic
        writer = csv.writer(f)
        writer.writerow(["time", "event_id", "event", "status", "user", "actor", "domain",
                         "source", "workstation", "logon_type", "failure_reason", "group"])
        for e in events:
            writer.writerow([
                fmt(e.time), e.event_id, e.name, e.status, e.user, e.actor, e.domain,
                e.source_ip, e.workstation, describe_logon_type(e.logon_type),
                describe_reason(e.failure_code) if e.event_id == 4625 else "", e.group,
            ])
    return path


def mitre_url(technique: str) -> str:
    return f"https://attack.mitre.org/techniques/{technique.replace('.', '/')}/"


def build_results(events: list[SecurityEvent], alerts: list[Alert], mode: str) -> dict:
    """Everything the dashboard needs, as plain JSON-friendly data."""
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
            "name": e.name,
            "category": e.category,
            "status": e.status,
            "time": e.time.isoformat(),
            "user": e.user,
            "actor": e.actor,
            "domain": e.domain,
            "source": e.source_ip,
            "workstation": e.workstation,
            "logon_type": e.logon_type,
            "logon_type_name": LOGON_TYPES.get(e.logon_type, ""),
            "failure_code": e.failure_code,
            "failure_reason": describe_reason(e.failure_code) if e.event_id == 4625 else "",
            "group": e.group,
            "is_admin_group": e.is_admin_group,
            "target_server": e.target_server,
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
    # Safety net: data from the real Security log must never reach the published dashboard
    if mode != "sample" and DASHBOARD_DIR in path.resolve().parents:
        raise RuntimeError("refusing to write live data into the dashboard folder")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
def load_input(args: argparse.Namespace) -> tuple[str, str, str]:
    """Return (xml_text, mode, label). mode is "sample" or "live"."""
    sample = (SAMPLE_FILE.read_text(encoding="utf-8"), "sample", "sample_events.xml (demo data)")
    if args.sample:
        return sample
    if not is_admin():
        print("[!] Reading the Windows Security log needs Administrator rights.")
        print("    Run PyCharm as Administrator to analyze your real log.")
        print("    Using the demo data for now.\n")
        return sample
    return load_live_events(args.max), "live", "Live Windows Security log"


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze Windows Security log events.")
    parser.add_argument("--sample", action="store_true",
                        help="use sample_events.xml instead of the live Security log")
    parser.add_argument("--max", type=int, default=5000,
                        help="max events to read from the live log (default: 5000)")
    parser.add_argument("--export-json", action="store_true",
                        help="also save the results as JSON (demo data -> dashboard/data/, "
                             "live data -> output/)")
    args = parser.parse_args()

    try:
        xml_text, mode, label = load_input(args)
    except RuntimeError as err:
        print(f"[!] Could not read the Security log: {err}")
        return 1

    tz = SAMPLE_TZ if mode == "sample" else None
    events = [e for e in parse_events(xml_text, tz) if not is_noise(e)]
    events.sort(key=lambda e: e.time)
    resolve_member_names(events)
    for index, ev in enumerate(events):
        ev.index = index
        ev.status = base_status(ev)

    alerts = run_detections(events)
    apply_alerts(alerts)
    print_report(events, alerts, label)

    csv_path = export_csv(events, mode)
    print(f"\nFull event list saved to: {csv_path.relative_to(BASE_DIR)}")

    if args.export_json:
        json_path = export_json(build_results(events, alerts, mode), mode)
        print(f"JSON results saved to:    {json_path.relative_to(BASE_DIR)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
