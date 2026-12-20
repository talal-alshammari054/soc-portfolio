"""Store and read analysis results (incidents, alerts, timelines, tasks)."""
import json

from .translation import build_incident_translations

TASK_STATUSES = ("open", "in_progress", "done")
JSON_COLUMNS = ("users", "ips", "hosts", "priority_factors", "mitre", "details", "alert_kinds",
                "control_ids", "related", "controls")


def _row(row):
    """sqlite3.Row -> dict, with JSON columns decoded."""
    if row is None:
        return None
    data = dict(row)
    for key in JSON_COLUMNS:
        if key in data and isinstance(data[key], str):
            data[key] = json.loads(data[key])
    return data


def _dump(value):
    return json.dumps(value, ensure_ascii=False)


def save_analysis(conn, user_id, filename, fmt, skipped, analysis):
    """Save one upload's results in a single transaction. Returns (upload_id, incident_ids)."""
    with conn:
        cur = conn.execute(
            "INSERT INTO uploads (filename, fmt, uploaded_by, events_parsed, lines_skipped,"
            " alert_count, period_start, period_end) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (filename, fmt, user_id, analysis["events"], skipped, analysis["alerts"],
             analysis["period"]["start"], analysis["period"]["end"]),
        )
        upload_id = cur.lastrowid
        incident_ids = []
        for inc in analysis["incidents"]:
            cur = conn.execute(
                "INSERT INTO incidents (upload_id, kind, severity, priority, priority_level,"
                " source_ip, location, users, ips, hosts, first_seen, last_seen, alert_count,"
                " event_count) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (upload_id, inc["kind"], inc["severity"], inc["priority"], inc["priority_level"],
                 inc["source_ip"], inc["location"], _dump(inc["users"]), _dump(inc["ips"]),
                 _dump(inc["hosts"]), inc["first_seen"], inc["last_seen"],
                 len(inc["alerts"]), inc["event_count"]),
            )
            incident_id = cur.lastrowid
            incident_ids.append(incident_id)
            conn.executemany(
                "INSERT INTO alerts (incident_id, kind, severity, title, priority, priority_level,"
                " priority_factors, source_ip, users, count, first_seen, last_seen, mitre, details)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [(incident_id, a["kind"], a["severity"], a["title"], a["priority"],
                  a["priority_level"], _dump(a["priority_factors"]), a["source_ip"],
                  _dump(a["users"]), a["count"], a["first_seen"], a["last_seen"],
                  _dump(a["mitre"]), _dump(a["details"])) for a in inc["alerts"]],
            )
            # Build and store the translations now, so display never recomputes them.
            kinds = []
            for a in inc["alerts"]:
                if a["kind"] not in kinds:
                    kinds.append(a["kind"])
            save_translations(conn, incident_id, build_incident_translations(
                dict(inc, id=incident_id, alert_count=len(inc["alerts"]), alert_kinds=kinds),
                inc["alerts"]))
            conn.executemany(
                "INSERT INTO incident_events (incident_id, seq, time, event_id, event_name, user,"
                " source_ip, host, logon_type, logon_type_name, failure_reason, status, location,"
                " alert_kinds) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [(incident_id, seq, e["time"], e["event_id"], e["name"], e["user"],
                  e["source_ip"], e["host"], e["logon_type"], e["logon_type_name"],
                  e["failure_reason"], e["status"], e["location"], _dump(e["alert_kinds"]))
                 for seq, e in enumerate(inc["timeline"], start=1)],
            )
    return upload_id, incident_ids


def save_translations(conn, incident_id, bundle):
    """Store one incident's translations (caller commits)."""
    conn.execute(
        "UPDATE incidents SET technical_description = ?, soc_steps = ?, control_ids = ?,"
        " translation_engine = ?, translated_at = datetime('now') WHERE id = ?",
        (bundle["technical_description"], bundle["soc_steps"], _dump(bundle["control_ids"]),
         bundle["engine"], incident_id),
    )
    conn.execute("DELETE FROM incident_business WHERE incident_id = ?", (incident_id,))
    conn.executemany(
        "INSERT INTO incident_business (incident_id, lang, summary, why, action, severity_label,"
        " related, controls) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        [(incident_id, lang, b["summary"], b["why"], b["action"], b["severity_label"],
          _dump(b["related"]), _dump(b["controls"])) for lang, b in bundle["business"].items()],
    )


def backfill_translations(conn):
    """Migration: translate incidents saved before translations were stored.
    Uses only the incident record and its alerts. Returns how many were filled."""
    ids = [row[0] for row in conn.execute(
        "SELECT id FROM incidents WHERE translated_at IS NULL ORDER BY id")]
    with conn:
        for incident_id in ids:
            incident = get_incident(conn, incident_id)
            save_translations(conn, incident_id,
                              build_incident_translations(incident, incident["alerts"]))
    return len(ids)


def business_views(conn, incident_ids, lang):
    """incident id -> stored plain-language view in `lang` (missing ids are absent)."""
    if not incident_ids:
        return {}
    marks = ",".join("?" * len(incident_ids))
    rows = conn.execute(
        f"SELECT b.*, i.priority_level AS severity, i.control_ids FROM incident_business b"
        f" JOIN incidents i ON i.id = b.incident_id"
        f" WHERE b.lang = ? AND b.incident_id IN ({marks})", (lang, *incident_ids))
    return {row["incident_id"]: _row(row) for row in rows}


def alert_kinds(conn, incident_ids):
    """incident id -> alert kinds, highest priority first."""
    result = {i: [] for i in incident_ids}
    if not incident_ids:
        return result
    marks = ",".join("?" * len(incident_ids))
    for row in conn.execute(
            f"SELECT incident_id, kind FROM alerts WHERE incident_id IN ({marks})"
            " ORDER BY priority DESC, id", tuple(incident_ids)):
        if row["kind"] not in result[row["incident_id"]]:
            result[row["incident_id"]].append(row["kind"])
    return result


def list_incidents(conn, limit=100):
    rows = [_row(r) for r in conn.execute(
        "SELECT * FROM incidents ORDER BY priority DESC, id DESC LIMIT ?", (limit,))]
    kinds = alert_kinds(conn, [r["id"] for r in rows])
    for row in rows:
        row["alert_kinds"] = kinds[row["id"]]
    return rows


def get_incident(conn, incident_id):
    incident = _row(conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone())
    if incident is None:
        return None
    incident["alerts"] = [_row(r) for r in conn.execute(
        "SELECT * FROM alerts WHERE incident_id = ? ORDER BY priority DESC, id", (incident_id,))]
    incident["timeline"] = [_row(r) for r in conn.execute(
        "SELECT * FROM incident_events WHERE incident_id = ? ORDER BY seq", (incident_id,))]
    incident["alert_kinds"] = []
    for alert in incident["alerts"]:
        if alert["kind"] not in incident["alert_kinds"]:
            incident["alert_kinds"].append(alert["kind"])
    incident["tasks"] = list_tasks(conn, incident_id=incident_id)
    incident["notes"] = list_notes(conn, incident_id)
    return incident


def list_notes(conn, incident_id):
    return [dict(r) for r in conn.execute(
        "SELECT n.id, n.body, n.created_at, u.username AS author, u.role AS author_role"
        " FROM incident_notes n LEFT JOIN users u ON u.id = n.author_id"
        " WHERE n.incident_id = ? ORDER BY n.id", (incident_id,))]


def summary(conn):
    counts = {level: 0 for level in ("critical", "high", "medium")}
    for row in conn.execute("SELECT priority_level, COUNT(*) AS n FROM incidents GROUP BY priority_level"):
        counts[row["priority_level"]] = row["n"]
    open_tasks = conn.execute("SELECT COUNT(*) FROM tasks WHERE status != 'done'").fetchone()[0]
    uploads = conn.execute("SELECT COUNT(*) FROM uploads").fetchone()[0]
    return {"incidents": sum(counts.values()), "by_level": counts,
            "open_tasks": open_tasks, "uploads": uploads}


def list_tasks(conn, incident_id=None):
    sql = ("SELECT t.*, u.username AS updated_by_name FROM tasks t"
           " LEFT JOIN users u ON u.id = t.updated_by")
    params = ()
    if incident_id is not None:
        sql += " WHERE t.incident_id = ?"
        params = (incident_id,)
    sql += (" ORDER BY CASE t.status WHEN 'open' THEN 0 WHEN 'in_progress' THEN 1 ELSE 2 END,"
            " t.id DESC")
    return [_row(r) for r in conn.execute(sql, params)]


def create_task(conn, request_text, technical_text, incident_id=None, created_by=None,
                request_type="other", translation_source="rules"):
    with conn:
        cur = conn.execute(
            "INSERT INTO tasks (incident_id, request_text, technical_text, created_by,"
            " request_type, translation_source) VALUES (?, ?, ?, ?, ?, ?)",
            (incident_id, request_text, technical_text, created_by, request_type,
             translation_source),
        )
    return cur.lastrowid


def update_task_status(conn, task_id, status, user_id):
    """Return True if the task exists and was updated."""
    if status not in TASK_STATUSES:
        raise ValueError(f"Unknown task status: {status}")
    with conn:
        cur = conn.execute(
            "UPDATE tasks SET status = ?, updated_by = ?, updated_at = datetime('now')"
            " WHERE id = ?",
            (status, user_id, task_id),
        )
    return cur.rowcount == 1
