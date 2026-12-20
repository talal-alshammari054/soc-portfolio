"""Turn uploaded CSV / JSON / text / Windows-XML logs into login-analyzer events.

Everything is parsed in memory; the raw file is never stored.

Accepted fields (CSV header or JSON keys, case-insensitive):
  time       ISO-8601, e.g. 2026-12-18T02:13:05+03:00 or 2026-12-18 02:13:05
  event_id   4624 / 4625 / ... (optional if `outcome` is given)
  outcome    success | failure (also: ok, accepted, failed, fail, denied)
  user       account name
  source_ip  also: ip, src, source, ip_address
  host       also: workstation, hostname, computer
  logon_type optional Windows logon type code (2, 3, 10, ...)
  reason     optional failure code, e.g. 0xc000006a

Text lines must start with a timestamp, then either key=value pairs with an
outcome word (FAILED / SUCCESS), or an sshd-style message
("Failed password for USER from IP" / "Accepted password for USER from IP").
"""
import csv
import io
import json
import re
from dataclasses import dataclass
from datetime import datetime

from .la_bridge import la

MAX_EVENTS = 50_000
ALLOWED_EXTENSIONS = {"csv", "json", "txt", "log", "xml"}

# Times without a zone are read as the log's local time (Saudi Arabia, UTC+3),
# the same zone login-analyzer uses for its sample data.
LOG_TZ = la.SAMPLE_TZ

# A logon with no logon type is treated as a person at a keyboard ("2"), so
# off-hours detection still applies to simple CSV/text logs.
DEFAULT_LOGON_TYPE = "2"

SUCCESS_WORDS = {"success", "succeeded", "ok", "accepted", "allow", "allowed",
                 "login_success", "logon_success"}
FAILURE_WORDS = {"failure", "failed", "fail", "denied", "deny", "rejected",
                 "login_failed", "logon_failed", "invalid"}

ALIASES = {
    "time": ("time", "timestamp", "datetime", "date", "@timestamp"),
    "event_id": ("event_id", "eventid", "event"),
    "outcome": ("outcome", "result", "status", "action"),
    "user": ("user", "username", "account", "target_user"),
    "source_ip": ("source_ip", "ip", "src", "src_ip", "source", "ip_address", "client_ip"),
    "host": ("host", "workstation", "hostname", "computer", "dest_host"),
    "logon_type": ("logon_type", "logontype"),
    "reason": ("reason", "failure_code", "substatus"),
}

TEXT_TIME_RE = re.compile(
    r"^\s*(?P<time>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<rest>.*)$"
)
KV_RE = re.compile(r"(\w+)=(\"[^\"]*\"|\S+)")
SSHD_FAILED_RE = re.compile(r"Failed \w+ for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)")
SSHD_OK_RE = re.compile(r"Accepted \w+ for (?P<user>\S+) from (?P<ip>\S+)")


class LogParseError(ValueError):
    """The upload cannot be read. The message is safe to show to the user."""


@dataclass
class ParseResult:
    events: list
    fmt: str
    skipped: int


def extension_of(filename):
    return filename.rsplit(".", 1)[-1].lower() if "." in filename else ""


def parse_time(raw):
    text = str(raw).strip().replace("Z", "+00:00")
    if " " in text and "T" not in text:
        text = text.replace(" ", "T", 1)
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=LOG_TZ)
    return dt.astimezone(LOG_TZ)


def outcome_to_event_id(value):
    word = str(value or "").strip().lower()
    if word in SUCCESS_WORDS:
        return 4624
    if word in FAILURE_WORDS:
        return 4625
    return None


def _pick(record, field):
    for key in ALIASES[field]:
        if key in record and record[key] not in (None, ""):
            return record[key]
    return None


def record_to_event(record):
    """One dict (keys already lower-case) -> SecurityEvent, or None if unusable."""
    time = parse_time(_pick(record, "time") or "")
    if time is None:
        return None

    event_id = None
    raw_id = _pick(record, "event_id")
    if raw_id is not None:
        try:
            event_id = int(str(raw_id).strip())
        except ValueError:
            event_id = outcome_to_event_id(raw_id)
    if event_id is None:
        event_id = outcome_to_event_id(_pick(record, "outcome"))
    if event_id not in la.EVENT_TYPES:
        return None

    user = str(_pick(record, "user") or "").strip()
    logon_type = str(_pick(record, "logon_type") or "").strip()
    if event_id in (4624, 4625) and not logon_type:
        logon_type = DEFAULT_LOGON_TYPE

    ev = la.SecurityEvent(
        event_id=event_id,
        time=time,
        user=user,
        source_ip=la.normalize_source(str(_pick(record, "source_ip") or "").strip()),
        workstation=str(_pick(record, "host") or "").strip(),
        logon_type=logon_type,
    )
    if event_id == 4625:
        ev.failure_code = str(_pick(record, "reason") or "").strip().lower()
    return ev


def _lower_keys(record):
    return {str(k).strip().lower(): v for k, v in record.items() if k is not None}


def parse_csv(text):
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise LogParseError("empty_csv")
    events, skipped = [], 0
    for row in reader:
        ev = record_to_event(_lower_keys(row))
        if ev is None:
            skipped += 1
        else:
            events.append(ev)
    return events, skipped


def parse_json(text):
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise LogParseError("bad_json") from exc
    if isinstance(data, dict):
        data = data.get("events", [])
    if not isinstance(data, list):
        raise LogParseError("bad_json")
    events, skipped = [], 0
    for item in data:
        ev = record_to_event(_lower_keys(item)) if isinstance(item, dict) else None
        if ev is None:
            skipped += 1
        else:
            events.append(ev)
    return events, skipped


def parse_text_line(line):
    match = TEXT_TIME_RE.match(line)
    if not match:
        return None
    rest = match.group("rest")
    record = {"time": match.group("time")}
    record.update({k.lower(): v.strip('"') for k, v in KV_RE.findall(rest)})

    sshd = SSHD_FAILED_RE.search(rest) or SSHD_OK_RE.search(rest)
    if sshd:
        record.setdefault("user", sshd.group("user"))
        record.setdefault("source_ip", sshd.group("ip"))
        record.setdefault("outcome", "failed" if sshd.re is SSHD_FAILED_RE else "accepted")
        record.setdefault("logon_type", "3")  # remote network logon
    elif _pick(record, "outcome") is None and _pick(record, "event_id") is None:
        words = {w.lower() for w in re.findall(r"[A-Za-z_]+", rest.split("=", 1)[0])}
        if words & FAILURE_WORDS:
            record["outcome"] = "failed"
        elif words & SUCCESS_WORDS:
            record["outcome"] = "success"
    return record_to_event(record)


def parse_text(text):
    events, skipped = [], 0
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        ev = parse_text_line(line)
        if ev is None:
            skipped += 1
        else:
            events.append(ev)
    return events, skipped


def parse_xml(text):
    upper = text.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        raise LogParseError("xml_dtd")  # refuse DTDs / entity tricks
    try:
        events = la.parse_events(text, LOG_TZ)
    except Exception as exc:  # malformed XML from an upload
        raise LogParseError("bad_xml") from exc
    la.resolve_member_names(events)
    return events, 0


PARSERS = {"csv": parse_csv, "json": parse_json, "txt": parse_text, "log": parse_text,
           "xml": parse_xml}


def decode(data):
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise LogParseError("not_utf8") from exc


def parse_upload(filename, data):
    fmt = extension_of(filename)
    if fmt not in ALLOWED_EXTENSIONS:
        raise LogParseError("bad_extension")
    text = decode(data)
    if not text.strip():
        raise LogParseError("empty_file")
    events, skipped = PARSERS[fmt](text)
    if len(events) > MAX_EVENTS:
        raise LogParseError("too_many_events")
    if not events:
        raise LogParseError("no_events")
    return ParseResult(events=events, fmt="txt" if fmt == "log" else fmt, skipped=skipped)
