"""Risk register and incident notes."""
RISK_STATUSES = ("open", "in_treatment", "accepted", "closed")
RISK_SEVERITIES = ("low", "medium", "high", "critical")
MAX_TEXT = 2000


def clean_text(value, limit=MAX_TEXT, single_line=False):
    """Trim user text. Single-line fields collapse whitespace; others keep line breaks."""
    text = str(value or "")
    if single_line:
        text = " ".join(text.split())
    else:
        text = "\n".join(line.rstrip() for line in text.replace("\r\n", "\n").split("\n")).strip()
    return text[:limit]


def add_note(conn, incident_id, author_id, body):
    with conn:
        cur = conn.execute(
            "INSERT INTO incident_notes (incident_id, author_id, body) VALUES (?, ?, ?)",
            (incident_id, author_id, body),
        )
    return cur.lastrowid


def create_risk(conn, title, control_id, severity, recommendation, created_by,
                incident_id=None):
    if severity not in RISK_SEVERITIES:
        raise ValueError(f"Unknown severity: {severity}")
    with conn:
        cur = conn.execute(
            "INSERT INTO risks (incident_id, title, control_id, severity, recommendation,"
            " created_by) VALUES (?, ?, ?, ?, ?, ?)",
            (incident_id, title, control_id, severity, recommendation, created_by),
        )
    return cur.lastrowid


def list_risks(conn):
    return [dict(r) for r in conn.execute(
        "SELECT r.*, u.username AS updated_by_name FROM risks r"
        " LEFT JOIN users u ON u.id = r.updated_by"
        " ORDER BY CASE r.status WHEN 'open' THEN 0 WHEN 'in_treatment' THEN 1"
        " WHEN 'accepted' THEN 2 ELSE 3 END,"
        " CASE r.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2"
        " ELSE 3 END, r.id DESC")]


def risks_for_incident(conn, incident_id):
    return [dict(r) for r in conn.execute(
        "SELECT * FROM risks WHERE incident_id = ? ORDER BY id", (incident_id,))]


def update_risk(conn, risk_id, status, recommendation, user_id):
    if status not in RISK_STATUSES:
        raise ValueError(f"Unknown risk status: {status}")
    with conn:
        cur = conn.execute(
            "UPDATE risks SET status = ?, recommendation = ?, updated_by = ?,"
            " updated_at = datetime('now') WHERE id = ?",
            (status, recommendation, user_id, risk_id),
        )
    return cur.rowcount == 1


def risk_summary(conn):
    counts = {s: 0 for s in RISK_STATUSES}
    for row in conn.execute("SELECT status, COUNT(*) AS n FROM risks GROUP BY status"):
        counts[row["status"]] = row["n"]
    return counts
