"""
Login Attempt Analyzer - محلل محاولات تسجيل الدخول

يقرأ سجل Security في ويندوز ويحلل:
  - Event 4624: تسجيل دخول ناجح
  - Event 4625: تسجيل دخول فاشل

ويكشف نمطين يشوفهم محلل SOC كثير:
  1. Brute Force: محاولات فاشلة كثيرة من نفس المصدر في وقت قصير  (MITRE T1110)
  2. دخول ناجح بعد عدة محاولات فاشلة على نفس الحساب            (MITRE T1078)

التشغيل:
  python login_analyzer.py            -> السجل الحقيقي (يحتاج صلاحيات Administrator)
  python login_analyzer.py --sample   -> بيانات تجريبية من sample_events.xml
"""

import argparse
import csv
import ctypes
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

# ---------------------------------------------------------------------------
# الإعدادات - غيّرها وجرّب وش يصير
# ---------------------------------------------------------------------------
BRUTE_FORCE_THRESHOLD = 5                 # كم محاولة فاشلة تعتبر هجوم
BRUTE_FORCE_WINDOW = timedelta(minutes=10)  # خلال كم دقيقة
SUCCESS_AFTER_FAILURES_MIN = 3            # كم فشل قبل النجاح يخلينا نشك

BASE_DIR = Path(__file__).resolve().parent
SAMPLE_FILE = BASE_DIR / "sample_events.xml"
REPORT_FILE = BASE_DIR / "login_events_report.csv"

# كل أحداث ويندوز مكتوبة بهذا الـ namespace في XML
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

# نوع الدخول LogonType - مهم جداً في التحقيق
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

# سبب الفشل SubStatus - يقول لك ليش فشل الدخول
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

# حسابات النظام اللي تسبب ضجيج في أحداث النجاح
NOISE_USERS = {"system", "local service", "network service", "anonymous logon", "-", ""}


# ---------------------------------------------------------------------------
# هياكل البيانات
# ---------------------------------------------------------------------------
@dataclass
class LogonEvent:
    event_id: int
    time: datetime
    user: str
    domain: str
    source_ip: str
    workstation: str
    logon_type: str
    status: str

    @property
    def succeeded(self) -> bool:
        return self.event_id == 4624


@dataclass
class Alert:
    severity: str
    title: str
    details: list[str] = field(default_factory=list)
    mitre: str = ""


# ---------------------------------------------------------------------------
# قراءة الأحداث
# ---------------------------------------------------------------------------
def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except AttributeError:  # مو ويندوز
        return False


def decode_output(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("oem", errors="replace")


def load_live_events(max_events: int) -> str:
    """يسحب أحداث 4624 و 4625 من سجل Security باستخدام أداة wevtutil المدمجة في ويندوز."""
    cmd = [
        "wevtutil", "qe", "Security",
        "/q:*[System[(EventID=4624 or EventID=4625)]]",
        "/f:xml",       # الصيغة XML
        "/rd:true",     # الأحدث أول
        f"/c:{max_events}",
    ]
    result = subprocess.run(cmd, capture_output=True)
    if result.returncode != 0:
        raise RuntimeError(decode_output(result.stderr).strip())
    return decode_output(result.stdout)


def parse_time(raw: str) -> datetime:
    # مثال: 2026-12-18T07:02:11.1234567Z  -> نحوله لتوقيت جهازك
    dt = datetime.strptime(raw[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    return dt.astimezone()


def normalize_source(ip: str) -> str:
    return "local" if ip in ("", "-", "::1", "127.0.0.1") else ip


def parse_events(xml_text: str) -> list[LogonEvent]:
    text = xml_text.strip()
    if not text:
        return []
    # wevtutil يطلع أحداث ورا بعض بدون عنصر جذر، فنغلفها بـ <Events>
    if "<Events>" not in text:
        text = f"<Events>{text}</Events>"
    root = ET.fromstring(text)

    events = []
    for ev in root.findall("e:Event", NS):
        system = ev.find("e:System", NS)
        event_id = int(system.find("e:EventID", NS).text)
        time_raw = system.find("e:TimeCreated", NS).get("SystemTime")
        data = {d.get("Name"): (d.text or "") for d in ev.findall("e:EventData/e:Data", NS)}

        status = data.get("SubStatus", "")
        if status in ("", "0x0"):
            status = data.get("Status", "")

        events.append(LogonEvent(
            event_id=event_id,
            time=parse_time(time_raw),
            user=data.get("TargetUserName", "-"),
            domain=data.get("TargetDomainName", ""),
            source_ip=normalize_source(data.get("IpAddress", "")),
            workstation=data.get("WorkstationName", ""),
            logon_type=data.get("LogonType", ""),
            status=status.lower(),
        ))
    return events


def is_noise(ev: LogonEvent) -> bool:
    user = ev.user.lower()
    if user.endswith("$"):  # حسابات الأجهزة
        return True
    if ev.succeeded:
        if user in NOISE_USERS or user.startswith(("dwm-", "umfd-")):
            return True
        if ev.logon_type == "5":  # الخدمات تسجل دخول طول الوقت
            return True
    return False


# ---------------------------------------------------------------------------
# الكشف Detection
# ---------------------------------------------------------------------------
def detect_brute_force(failures: list[LogonEvent]) -> list[Alert]:
    """نافذة زمنية متحركة: أكبر عدد محاولات فاشلة من نفس المصدر خلال BRUTE_FORCE_WINDOW."""
    by_source = defaultdict(list)
    for ev in failures:
        by_source[ev.source_ip].append(ev)

    alerts = []
    for source, evs in by_source.items():
        evs.sort(key=lambda e: e.time)
        start = 0
        best_count, best_slice = 0, (0, 0)
        for end in range(len(evs)):
            while evs[end].time - evs[start].time > BRUTE_FORCE_WINDOW:
                start += 1
            if end - start + 1 > best_count:
                best_count, best_slice = end - start + 1, (start, end)

        if best_count >= BRUTE_FORCE_THRESHOLD:
            window = evs[best_slice[0]:best_slice[1] + 1]
            duration = window[-1].time - window[0].time
            users = sorted({e.user for e in window})
            alerts.append(Alert(
                severity="HIGH",
                title=f"Possible brute force from {source}",
                details=[
                    f"{best_count} failed logons in {format_duration(duration)} "
                    f"({fmt(window[0].time)} -> {fmt(window[-1].time)})",
                    f"Accounts tried: {', '.join(users)}",
                    f"Logon type: {describe_logon_type(window[0].logon_type)}",
                ],
                mitre="T1110 - Brute Force",
            ))
    return alerts


def detect_success_after_failures(failures: list[LogonEvent],
                                  successes: list[LogonEvent]) -> list[Alert]:
    """دخول ناجح سبقه فشل متكرر على نفس الحساب = ممكن المهاجم خمّن كلمة السر."""
    fails_by_user = defaultdict(list)
    for ev in failures:
        fails_by_user[ev.user.lower()].append(ev)

    alerts, seen = [], set()
    for ok in sorted(successes, key=lambda e: e.time):
        key = ok.user.lower()
        if key in seen:
            continue
        prior = [f for f in fails_by_user.get(key, [])
                 if timedelta(0) <= ok.time - f.time <= BRUTE_FORCE_WINDOW]
        if len(prior) >= SUCCESS_AFTER_FAILURES_MIN:
            seen.add(key)
            sources = sorted({f.source_ip for f in prior})
            alerts.append(Alert(
                severity="CRITICAL",
                title=f"Successful logon after {len(prior)} failures: {ok.user}",
                details=[
                    f"Success at {fmt(ok.time)} from {ok.source_ip} "
                    f"({describe_logon_type(ok.logon_type)})",
                    f"Failures came from: {', '.join(sources)}",
                    "Action: verify with the account owner, reset password, check what the session did",
                ],
                mitre="T1078 - Valid Accounts",
            ))
    return alerts


# ---------------------------------------------------------------------------
# التقرير
# ---------------------------------------------------------------------------
def fmt(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def format_duration(td: timedelta) -> str:
    seconds = int(td.total_seconds())
    return f"{seconds}s" if seconds < 60 else f"{seconds // 60}m {seconds % 60}s"


def describe_logon_type(code: str) -> str:
    return f"{code} - {LOGON_TYPES.get(code, 'Other')}"


def describe_reason(status: str) -> str:
    return FAILURE_REASONS.get(status, f"Other ({status or 'unknown'})")


def print_top(title: str, counter: Counter, limit: int = 5) -> None:
    print(f"\n{title}")
    print("-" * len(title))
    if not counter:
        print("  (none)")
    for name, count in counter.most_common(limit):
        print(f"  {count:>5}  {name}")


def print_report(failures, successes, alerts, source_label) -> None:
    line = "=" * 64
    print(line)
    print("  LOGIN ATTEMPT ANALYSIS REPORT")
    print(f"  Source: {source_label}")
    print(line)

    everything = failures + successes
    if not everything:
        print("\nNo logon events found.")
        return

    print(f"Period:             {fmt(min(e.time for e in everything))}  ->  "
          f"{fmt(max(e.time for e in everything))}")
    print(f"Failed logons:      {len(failures)}")
    print(f"Successful logons:  {len(successes)}  (system/service noise filtered)")

    print_top("Top targeted accounts (failed)", Counter(e.user for e in failures))
    print_top("Top sources (failed)", Counter(e.source_ip for e in failures))
    print_top("Failure reasons", Counter(describe_reason(e.status) for e in failures))
    print_top("Logon types (failed)", Counter(describe_logon_type(e.logon_type) for e in failures))

    print(f"\n{line}")
    print(f"  ALERTS: {len(alerts)}")
    print(line)
    if not alerts:
        print("  No suspicious patterns found.")
    for alert in alerts:
        print(f"\n[{alert.severity}] {alert.title}")
        for detail in alert.details:
            print(f"    {detail}")
        print(f"    MITRE ATT&CK: {alert.mitre}")


def export_csv(events: list[LogonEvent], path: Path) -> None:
    with path.open("w", newline="", encoding="utf-8-sig") as f:  # utf-8-sig عشان Excel يقرأ العربي
        writer = csv.writer(f)
        writer.writerow(["time", "event_id", "result", "user", "domain", "source",
                         "workstation", "logon_type", "failure_reason"])
        for e in events:
            writer.writerow([
                fmt(e.time), e.event_id, "SUCCESS" if e.succeeded else "FAILED",
                e.user, e.domain, e.source_ip, e.workstation,
                describe_logon_type(e.logon_type),
                "" if e.succeeded else describe_reason(e.status),
            ])


# ---------------------------------------------------------------------------
def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze Windows logon events (4624/4625).")
    parser.add_argument("--sample", action="store_true",
                        help="use sample_events.xml instead of the live Security log")
    parser.add_argument("--max", type=int, default=5000,
                        help="max events to read from the live log (default: 5000)")
    args = parser.parse_args()

    if args.sample:
        xml_text, label = SAMPLE_FILE.read_text(encoding="utf-8"), "sample_events.xml (demo data)"
    elif not is_admin():
        print("[!] Reading the Windows Security log needs Administrator rights.")
        print("    Run PyCharm as Administrator to analyze your real log.")
        print("    Using the demo data for now.\n")
        xml_text, label = SAMPLE_FILE.read_text(encoding="utf-8"), "sample_events.xml (demo data)"
    else:
        try:
            xml_text, label = load_live_events(args.max), "Live Windows Security log"
        except RuntimeError as err:
            print(f"[!] Could not read the Security log: {err}")
            return 1

    events = [e for e in parse_events(xml_text) if not is_noise(e)]
    failures = [e for e in events if not e.succeeded]
    successes = [e for e in events if e.succeeded]

    alerts = detect_brute_force(failures) + detect_success_after_failures(failures, successes)
    print_report(failures, successes, alerts, label)

    export_csv(sorted(events, key=lambda e: e.time), REPORT_FILE)
    print(f"\nFull event list saved to: {REPORT_FILE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
