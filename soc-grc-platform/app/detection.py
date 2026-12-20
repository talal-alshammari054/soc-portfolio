"""Detection pipeline for uploaded logs.

1. login-analyzer's own detections run unchanged (brute force = 5 failures in
   10 minutes, off-hours = 00:00-04:59, plus its other rules).
2. A new rule flags successful logons from an unusual location, using the
   fictional data/ip_locations.json.
3. Every alert gets a 0-100 priority score (type + frequency + time).
4. Related alerts (same source IP, or same user when there is no IP) are
   grouped into one incident with a technical timeline.
"""
import ipaddress
import json
from collections import defaultdict
from pathlib import Path

from .la_bridge import la

DEFAULT_LOCATIONS = Path(__file__).resolve().parent.parent / "data" / "ip_locations.json"

BRUTE_FORCE_THRESHOLD = la.BRUTE_FORCE_THRESHOLD   # 5 failures...
BRUTE_FORCE_WINDOW = la.BRUTE_FORCE_WINDOW         # ...in 10 minutes
OFF_HOURS = la.OFF_HOURS                           # (0, 5)
BUSINESS_HOURS = (7, 19)                           # 07:00-18:59

# Priority score: how bad the alert type is on its own...
TYPE_POINTS = {
    "new_admin_account": 50,
    "log_cleared": 50,
    "unusual_location": 48,
    "success_after_failures": 45,
    "admin_group_add": 40,
    "brute_force": 35,
    "password_spraying": 35,
    "off_hours_logon": 20,
}
DEFAULT_TYPE_POINTS = 25
# ...plus how often it happened...
POINTS_PER_EVENT = 3
MAX_FREQUENCY_POINTS = 30
# ...plus when it happened.
OFF_HOURS_POINTS = 20
AFTER_HOURS_POINTS = 10

PRIORITY_LEVELS = ((70, "critical"), (45, "high"), (0, "medium"))
SEVERITY_RANK = {"MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


# ---------------------------------------------------------------------------
# Unusual location
# ---------------------------------------------------------------------------
class Locator:
    def __init__(self, data):
        self.home_countries = {c.upper() for c in data.get("home_countries", [])}
        self.networks = []
        for net in data.get("networks", []):
            self.networks.append((ipaddress.ip_network(net["cidr"]), net))
        # most specific network first
        self.networks.sort(key=lambda item: item[0].prefixlen, reverse=True)

    @classmethod
    def from_file(cls, path=DEFAULT_LOCATIONS):
        return cls(json.loads(Path(path).read_text(encoding="utf-8")))

    def locate(self, ip):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for network, info in self.networks:
            if addr in network:
                return info
        return None

    def is_unusual(self, ip):
        info = self.locate(ip)
        return info is not None and info["country"].upper() not in self.home_countries


def detect_unusual_location(events, locator):
    """Successful logons from a country outside home_countries (one alert per user + IP)."""
    groups = defaultdict(list)
    for ev in events:
        if ev.event_id == 4624 and locator.is_unusual(ev.source_ip):
            groups[(ev.user.lower(), ev.source_ip)].append(ev)

    alerts = []
    for (_user, ip), evs in groups.items():
        info = locator.locate(ip)
        alerts.append(la.Alert(
            kind="unusual_location",
            severity="HIGH",
            title=f"Logon from unusual location: {evs[0].user} from {info['label']}",
            mitre=["T1078"],
            events=evs,
            source=ip,
            users=[evs[0].user],
            details=[
                f"{len(evs)} successful logon(s) from {ip} ({info['city']}, {info['country']})",
                f"Expected countries: {', '.join(sorted(locator.home_countries))}",
            ],
        ))
    return alerts


# ---------------------------------------------------------------------------
# Priority score
# ---------------------------------------------------------------------------
def time_band(dt):
    if OFF_HOURS[0] <= dt.hour < OFF_HOURS[1]:
        return "off_hours"
    if not BUSINESS_HOURS[0] <= dt.hour < BUSINESS_HOURS[1]:
        return "after_hours"
    return "business_hours"


def priority_level(score):
    for minimum, level in PRIORITY_LEVELS:
        if score >= minimum:
            return level
    return "medium"


def score_alert(alert):
    """Return (score 0-100, factors) where factors explain every point."""
    type_points = TYPE_POINTS.get(alert.kind, DEFAULT_TYPE_POINTS)
    count = len(alert.events)
    freq_points = min(MAX_FREQUENCY_POINTS, POINTS_PER_EVENT * count)
    band = time_band(alert.time)
    time_points = {"off_hours": OFF_HOURS_POINTS, "after_hours": AFTER_HOURS_POINTS}.get(band, 0)
    score = min(100, type_points + freq_points + time_points)
    factors = [
        {"factor": "type", "value": alert.kind, "points": type_points},
        {"factor": "frequency", "value": count, "points": freq_points},
        {"factor": "time", "value": band, "points": time_points},
    ]
    return score, factors


# ---------------------------------------------------------------------------
# Pipeline
# ---------------------------------------------------------------------------
def prepare_events(events):
    """Same preparation as login-analyzer's main(): drop noise, sort, number, base status."""
    events = [e for e in events if not la.is_noise(e)]
    events.sort(key=lambda e: e.time)
    for index, ev in enumerate(events):
        ev.index = index
        ev.status = la.base_status(ev)
    return events


def event_dict(ev, locator, kinds_by_index):
    info = locator.locate(ev.source_ip)
    return {
        "index": ev.index,
        "time": ev.time.isoformat(),
        "event_id": ev.event_id,
        "name": ev.name,
        "user": ev.user,
        "source_ip": ev.source_ip,
        "host": ev.workstation,
        "logon_type": ev.logon_type,
        "logon_type_name": la.LOGON_TYPES.get(ev.logon_type, ""),
        "failure_reason": la.describe_reason(ev.failure_code) if ev.event_id == 4625 else "",
        "status": ev.status,
        "location": info["label"] if info else "",
        "alert_kinds": sorted(kinds_by_index.get(ev.index, ())),
    }


def alert_dict(alert):
    score, factors = score_alert(alert)
    return {
        "number": alert.id,
        "kind": alert.kind,
        "severity": alert.severity,
        "status": alert.status,
        "title": alert.title,
        "priority": score,
        "priority_level": priority_level(score),
        "priority_factors": factors,
        "source_ip": alert.source,
        "actor": alert.actor,
        "users": alert.users,
        "count": len(alert.events),
        "first_seen": alert.time.isoformat(),
        "last_seen": alert.time_end.isoformat(),
        "mitre": [{"id": t, "name": la.MITRE_TECHNIQUES.get(t, ""), "url": la.mitre_url(t)}
                  for t in alert.mitre],
        "details": alert.details,
        "_events": alert.events,
    }


def incident_key(alert):
    if alert.source and alert.source != "local":
        return ("ip", alert.source)
    user = (alert.users[0] if alert.users else alert.actor or "unknown").lower()
    return ("user", user)


def build_incidents(alerts, locator):
    groups = defaultdict(list)
    for alert in alerts:
        groups[incident_key(alert)].append(alert)

    incidents = []
    for (key_type, key_value), members in groups.items():
        alert_dicts = [alert_dict(a) for a in members]
        alert_dicts.sort(key=lambda a: (-a["priority"], a["first_seen"]))
        lead = alert_dicts[0]

        events, kinds_by_index = {}, defaultdict(set)
        for a in alert_dicts:
            for ev in a.pop("_events"):
                events[ev.index] = ev
                kinds_by_index[ev.index].add(a["kind"])
        timeline = [event_dict(ev, locator, kinds_by_index)
                    for ev in sorted(events.values(), key=lambda e: (e.time, e.index))]

        users = sorted({u for a in alert_dicts for u in a["users"] if u}, key=str.lower)
        ips = sorted({e["source_ip"] for e in timeline if e["source_ip"]})
        hosts = sorted({e["host"] for e in timeline if e["host"] and e["host"] != "-"})
        incidents.append({
            "kind": lead["kind"],
            "severity": max((a["severity"] for a in alert_dicts), key=SEVERITY_RANK.get),
            "priority": lead["priority"],
            "priority_level": lead["priority_level"],
            "group_by": key_type,
            "source_ip": key_value if key_type == "ip" else "",
            "location": (locator.locate(key_value) or {}).get("label", "") if key_type == "ip" else "",
            "users": users,
            "ips": ips,
            "hosts": hosts,
            "first_seen": timeline[0]["time"],
            "last_seen": timeline[-1]["time"],
            "event_count": len(timeline),
            "alerts": alert_dicts,
            "timeline": timeline,
        })
    incidents.sort(key=lambda i: (-i["priority"], i["first_seen"]))
    return incidents


def analyze(events, locator=None):
    """Run every detection on parsed events and return plain, JSON-friendly results."""
    locator = locator or Locator.from_file()
    events = prepare_events(events)
    alerts = la.run_detections(events) + detect_unusual_location(events, locator)
    alerts.sort(key=lambda a: a.time)
    la.apply_alerts(alerts)
    incidents = build_incidents(alerts, locator)
    return {
        "events": len(events),
        "alerts": len(alerts),
        "period": {
            "start": events[0].time.isoformat() if events else None,
            "end": events[-1].time.isoformat() if events else None,
        },
        "incidents": incidents,
    }
