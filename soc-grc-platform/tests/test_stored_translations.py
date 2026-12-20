"""Phase 4: translations are built from fixed templates when the incident is
created, stored in the database, and read (never recomputed) on display."""
import re
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from app import create_app
from app.db import SCHEMA_VERSION, connect, create_schema
from app.translation import ENGINE
from tests.test_auth import TOKEN_RE, USERS
from tests.test_grc import GrcTestCase

PROJECT = Path(__file__).resolve().parent.parent


class TestStoredAtCreation(GrcTestCase):
    def test_every_incident_is_translated_and_stored(self):
        rows = self.rows("SELECT id, translation_engine, translated_at, technical_description,"
                         " soc_steps, control_ids FROM incidents")
        self.assertEqual(len(rows), 3)
        for inc_id, engine, at, tech, steps, controls in rows:
            self.assertEqual(engine, ENGINE)
            self.assertIsNotNone(at)
            self.assertTrue(tech.startswith(f"Incident #{inc_id}:"))
            self.assertTrue(steps.startswith("1. "))
            self.assertIn(f"incident #{inc_id}", steps)
            self.assertIn('"iam"', controls)
            langs = self.rows("SELECT lang FROM incident_business WHERE incident_id = ?"
                              " ORDER BY lang", (inc_id,))
            self.assertEqual(langs, [("ar",), ("en",)])

    def test_top_incident_content(self):
        tech, steps = self.rows("SELECT technical_description, soc_steps FROM incidents"
                                " WHERE id = ?", (self.top_id,))[0]
        for text in ("203.0.113.45", "sara", "SRV-FILE01", "T1110.001", "success_after_failures"):
            self.assertIn(text, tech)
        self.assertIn("force a password reset", steps)     # lead kind first
        self.assertIn("Block source IP(s) 203.0.113.45", steps)
        numbers = [int(n) for n in re.findall(r"^(\d+)\. ", steps, re.M)]
        self.assertEqual(numbers, list(range(1, len(numbers) + 1)))
        self.assertEqual(len(set(steps.splitlines())), len(steps.splitlines()))

        ar, en = self.rows("SELECT summary FROM incident_business WHERE incident_id = ?"
                           " ORDER BY lang", (self.top_id,))
        self.assertTrue(ar[0].startswith(f"الحادثة رقم #{self.top_id}:"))
        self.assertIn("إدارة الهوية والوصول", ar[0])
        self.assertTrue(en[0].startswith(f"Incident #{self.top_id}:"))

    def test_business_text_has_no_raw_log_details(self):
        for (summary, why, action) in self.rows("SELECT summary, why, action FROM incident_business"):
            for token in ("4625", "T1110", "0xc000006a", "203.0.113.45"):
                self.assertNotIn(token, summary + why + action)

    def test_display_reads_stored_text_without_recomputing(self):
        boom = AssertionError("translation recomputed on display")
        with mock.patch("app.translation.incident_to_business", side_effect=boom), \
                mock.patch("app.incidents.build_incident_translations", side_effect=boom):
            for client, path in ((self.client, "/grc/"), (self.client, f"/grc/incidents/{self.top_id}"),
                                 (self.soc, f"/soc/incidents/{self.top_id}")):
                self.assertEqual(client.get(path).status_code, 200, path)

    def test_pages_show_the_stored_values(self):
        conn = sqlite3.connect(self.db_path)
        conn.execute("UPDATE incident_business SET summary = 'STORED-SUMMARY-MARK'"
                     " WHERE incident_id = ? AND lang = 'ar'", (self.top_id,))
        conn.execute("UPDATE incidents SET technical_description = 'STORED-TECH-MARK'"
                     " WHERE id = ?", (self.top_id,))
        conn.commit()
        conn.close()
        self.assertIn("STORED-SUMMARY-MARK", self.client.get("/grc/").get_data(as_text=True))
        soc_html = self.soc.get(f"/soc/incidents/{self.top_id}").get_data(as_text=True)
        self.assertIn("STORED-TECH-MARK", soc_html)      # original, side by side...
        self.assertIn("STORED-SUMMARY-MARK", soc_html)   # ...with the translation

    def test_english_page_uses_english_row(self):
        self.client.post("/lang/en", data={"csrf_token": self.csrf, "next": "/grc/"})
        html = self.client.get(f"/grc/incidents/{self.top_id}").get_data(as_text=True)
        self.assertIn(f"Incident #{self.top_id}:", html)

    def test_grc_request_technical_steps_are_stored(self):
        self.post(f"/grc/incidents/{self.top_id}/requests", request_type="review_logs")
        tech, source = self.rows("SELECT technical_text, translation_source FROM tasks")[0]
        self.assertTrue(tech.startswith("1. Review authentication logs"))
        self.assertEqual(source, "rules")


# Tables exactly as Phase 3 created them (before stored translations existed).
PHASE3_SQL = """
CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL, role TEXT NOT NULL, is_demo INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now')));
CREATE TABLE uploads (id INTEGER PRIMARY KEY AUTOINCREMENT, filename TEXT NOT NULL,
    fmt TEXT NOT NULL, uploaded_by INTEGER NOT NULL, uploaded_at TEXT NOT NULL DEFAULT (datetime('now')),
    events_parsed INTEGER NOT NULL, lines_skipped INTEGER NOT NULL DEFAULT 0,
    alert_count INTEGER NOT NULL DEFAULT 0, period_start TEXT, period_end TEXT);
CREATE TABLE incidents (id INTEGER PRIMARY KEY AUTOINCREMENT, upload_id INTEGER NOT NULL,
    kind TEXT NOT NULL, severity TEXT NOT NULL, priority INTEGER NOT NULL,
    priority_level TEXT NOT NULL, source_ip TEXT NOT NULL DEFAULT '', location TEXT NOT NULL DEFAULT '',
    users TEXT NOT NULL DEFAULT '[]', ips TEXT NOT NULL DEFAULT '[]', hosts TEXT NOT NULL DEFAULT '[]',
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, alert_count INTEGER NOT NULL,
    event_count INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'open',
    created_at TEXT NOT NULL DEFAULT (datetime('now')));
CREATE TABLE alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id INTEGER NOT NULL,
    kind TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL, priority INTEGER NOT NULL,
    priority_level TEXT NOT NULL, priority_factors TEXT NOT NULL DEFAULT '[]',
    source_ip TEXT NOT NULL DEFAULT '', users TEXT NOT NULL DEFAULT '[]', count INTEGER NOT NULL,
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, mitre TEXT NOT NULL DEFAULT '[]',
    details TEXT NOT NULL DEFAULT '[]');
INSERT INTO users (username, password_hash, role) VALUES ('grc_old', 'x', 'grc');
INSERT INTO uploads (filename, fmt, uploaded_by, events_parsed) VALUES ('old.csv', 'csv', 1, 9);
INSERT INTO incidents (upload_id, kind, severity, priority, priority_level, source_ip, location,
    users, ips, hosts, first_seen, last_seen, alert_count, event_count)
    VALUES (1, 'brute_force', 'HIGH', 79, 'critical', '203.0.113.45', 'Hosting provider (Netherlands)',
    '["sara"]', '["203.0.113.45"]', '["SRV-FILE01"]', '2026-12-19T02:10:02+03:00',
    '2026-12-19T02:16:30+03:00', 2, 8);
INSERT INTO alerts (incident_id, kind, severity, title, priority, priority_level, count,
    first_seen, last_seen, mitre) VALUES
    (1, 'brute_force', 'HIGH', 'Possible brute force', 79, 'critical', 8,
     '2026-12-19T02:10:02+03:00', '2026-12-19T02:16:30+03:00',
     '[{"id": "T1110.001", "name": "", "url": ""}]'),
    (1, 'off_hours_logon', 'MEDIUM', 'Off-hours', 43, 'medium', 1,
     '2026-12-19T02:10:02+03:00', '2026-12-19T02:10:02+03:00', '[{"id": "T1078"}]');
"""


class TestMigration(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / "phase3.db")
        conn = sqlite3.connect(self.path)
        conn.executescript(PHASE3_SQL)
        conn.close()

    def tearDown(self):
        self.tmp.cleanup()

    def test_existing_db_upgraded_in_place(self):
        conn = connect(self.path)
        create_schema(conn)
        create_schema(conn)  # second run changes nothing
        inc = conn.execute("SELECT * FROM incidents WHERE id = 1").fetchone()
        self.assertEqual(inc["translation_engine"], ENGINE)
        self.assertIn("T1110.001", inc["technical_description"])
        self.assertIn("off_hours_logon", inc["technical_description"])
        self.assertTrue(inc["soc_steps"].startswith("1. Block source IP(s) 203.0.113.45"))
        rows = conn.execute("SELECT lang, summary FROM incident_business ORDER BY lang").fetchall()
        self.assertEqual([r["lang"] for r in rows], ["ar", "en"])
        self.assertIn("الحادثة رقم #1:", rows[0]["summary"])
        self.assertIn("الخطورة: حرجة", rows[0]["summary"])
        # original data untouched
        self.assertEqual((inc["kind"], inc["priority"], inc["users"]), ("brute_force", 79, '["sara"]'))
        self.assertEqual(conn.execute("SELECT username FROM users").fetchone()[0], "grc_old")
        self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
        conn.close()

    def test_app_starts_on_old_db_and_shows_translation(self):
        conn = sqlite3.connect(self.path)
        conn.execute("DELETE FROM users")
        conn.commit()
        conn.close()
        from app.auth import create_user
        app = create_app({"TESTING": True, "APP_ENV": "development", "SECRET_KEY": "t",
                          "DATABASE": self.path})
        conn = connect(self.path)
        create_user(conn, "grc_test", USERS["grc_test"][1], "grc")
        conn.close()
        client = app.test_client()
        token = TOKEN_RE.search(client.get("/login").get_data(as_text=True)).group(1)
        client.post("/login", data={"username": "grc_test", "password": USERS["grc_test"][1],
                                    "csrf_token": token})
        html = client.get("/grc/incidents/1").get_data(as_text=True)
        self.assertIn("الحادثة رقم #1:", html)
        self.assertIn("SRV-FILE01", html)


class TestNoExternalCalls(unittest.TestCase):
    def test_app_code_has_no_ai_or_network_client(self):
        pattern = re.compile(r"^\s*(import|from)\s+(anthropic|openai|requests|httpx|urllib\.request|"
                             r"http\.client|socket|aiohttp)\b", re.M)
        for path in list((PROJECT / "app").glob("*.py")) + [PROJECT / "seed.py"]:
            self.assertIsNone(pattern.search(path.read_text(encoding="utf-8")), path.name)

    def test_requirements_have_no_ai_sdk(self):
        text = (PROJECT / "requirements.txt").read_text(encoding="utf-8").lower()
        self.assertNotIn("anthropic", text)
        self.assertNotIn("ANTHROPIC", (PROJECT / ".env.example").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
