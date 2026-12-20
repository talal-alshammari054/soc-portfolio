"""GRC interface tests and the SOC <-> GRC flow."""
import sqlite3
import unittest

from app import create_app
from app.db import connect, create_schema
from tests.test_auth import TOKEN_RE, USERS, AuthTestCase


class GrcTestCase(AuthTestCase):
    def setUp(self):
        super().setUp()
        # SOC analyst loads the demo CSV in a separate client
        self.soc = self.app.test_client()
        token = TOKEN_RE.search(self.soc.get("/login").get_data(as_text=True)).group(1)
        self.soc.post("/login", data={"username": "soc_test", "password": USERS["soc_test"][1],
                                      "csrf_token": token})
        token = TOKEN_RE.search(self.soc.get("/soc/").get_data(as_text=True)).group(1)
        self.soc.post("/soc/sample", data={"csrf_token": token, "sample": "auth_sample.csv"})
        self.top_id = self.rows("SELECT id FROM incidents ORDER BY priority DESC LIMIT 1")[0][0]

        self.login("grc_test", USERS["grc_test"][1])
        self.csrf = self.token("/grc/")

    def rows(self, sql, params=()):
        conn = sqlite3.connect(self.db_path)
        try:
            return conn.execute(sql, params).fetchall()
        finally:
            conn.close()

    def post(self, path, **data):
        data["csrf_token"] = self.csrf
        return self.client.post(path, data=data)


class TestGrcPages(GrcTestCase):
    def test_dashboard_shows_plain_language(self):
        html = self.client.get("/grc/").get_data(as_text=True)
        self.assertIn(f"الحادثة رقم #{self.top_id}", html)
        self.assertIn("إدارة الهوية والوصول", html)
        self.assertIn("ما المطلوب؟", html)

    def test_incident_page_controls_and_collapsed_tech(self):
        html = self.client.get(f"/grc/incidents/{self.top_id}").get_data(as_text=True)
        self.assertIn("إدارة سجلات الأحداث", html)
        self.assertIn("الوثيقة الرسمية", html)  # review note
        self.assertIn("<details>", html)

    def test_english_view(self):
        self.client.post("/lang/en", data={"csrf_token": self.csrf, "next": "/grc/"})
        html = self.client.get("/grc/").get_data(as_text=True)
        self.assertIn(f"Incident #{self.top_id}:", html)

    def test_missing_incident_404(self):
        self.assertEqual(self.client.get("/grc/incidents/999").status_code, 404)
        self.assertEqual(self.post("/grc/incidents/999/notes", body="x").status_code, 404)


class TestRequestsFlow(GrcTestCase):
    def test_grc_request_becomes_soc_task_and_status_flows_back(self):
        resp = self.post(f"/grc/incidents/{self.top_id}/requests",
                         request_type="lockout_policy", note="خلال هذا الأسبوع")
        self.assertEqual(resp.status_code, 302)
        task_id, req, tech, rtype, src = self.rows(
            "SELECT id, request_text, technical_text, request_type, translation_source FROM tasks")[0]
        self.assertIn("قفل الحساب بعد 5", req)
        self.assertIn("threshold = 5", tech)
        self.assertEqual((rtype, src), ("lockout_policy", "rules"))

        soc_html = self.soc.get("/soc/tasks").get_data(as_text=True)
        self.assertIn("threshold = 5", soc_html)
        self.assertIn("خلال هذا الأسبوع", soc_html)

        token = TOKEN_RE.search(soc_html).group(1)
        self.soc.post(f"/soc/tasks/{task_id}/status", data={"csrf_token": token, "status": "done"})
        grc_html = self.client.get("/grc/requests").get_data(as_text=True)
        self.assertIn("منجزة", grc_html)

    def test_other_request_needs_a_note(self):
        self.post(f"/grc/incidents/{self.top_id}/requests", request_type="other", note="  ")
        self.assertEqual(self.rows("SELECT COUNT(*) FROM tasks")[0][0], 0)
        self.post(f"/grc/incidents/{self.top_id}/requests", request_type="other",
                  note="نحتاج تقريراً عن الحسابات الخاملة")
        self.assertEqual(self.rows("SELECT COUNT(*) FROM tasks")[0][0], 1)

    def test_unknown_request_type_rejected(self):
        resp = self.post(f"/grc/incidents/{self.top_id}/requests", request_type="rm_rf")
        self.assertEqual(resp.status_code, 400)

    def test_notes_visible_to_soc(self):
        self.post(f"/grc/incidents/{self.top_id}/notes", body="هذا الحساب يخص الإدارة المالية.")
        self.assertIn("هذا الحساب يخص الإدارة المالية.",
                      self.soc.get(f"/soc/incidents/{self.top_id}").get_data(as_text=True))

    def test_empty_note_rejected(self):
        self.post(f"/grc/incidents/{self.top_id}/notes", body="   ")
        self.assertEqual(self.rows("SELECT COUNT(*) FROM incident_notes")[0][0], 0)


class TestRiskRegister(GrcTestCase):
    def test_add_from_incident_then_update(self):
        self.post(f"/grc/incidents/{self.top_id}/risks", title="سرقة بيانات دخول",
                  control_id="iam", severity="critical", recommendation="تفعيل MFA")
        risk_id, inc, control, sev, status = self.rows(
            "SELECT id, incident_id, control_id, severity, status FROM risks")[0]
        self.assertEqual((inc, control, sev, status), (self.top_id, "iam", "critical", "open"))

        self.post(f"/grc/risks/{risk_id}", status="in_treatment", recommendation="MFA خلال أسبوع")
        self.assertEqual(self.rows("SELECT status, recommendation FROM risks")[0],
                         ("in_treatment", "MFA خلال أسبوع"))
        html = self.client.get("/grc/risks").get_data(as_text=True)
        for text in ("سرقة بيانات دخول", "إدارة الهوية والوصول", "حرجة", "قيد المعالجة"):
            self.assertIn(text, html)

    def test_manual_risk(self):
        self.post("/grc/risks", title="غياب سياسة كلمات المرور", control_id="iam",
                  severity="medium", recommendation="اعتماد سياسة")
        self.assertEqual(self.rows("SELECT incident_id FROM risks")[0][0], None)

    def test_invalid_values_rejected(self):
        self.assertEqual(self.post("/grc/risks", title="x", control_id="nca-9-9",
                                   severity="high", recommendation="y").status_code, 400)
        self.assertEqual(self.post("/grc/risks", title="x", control_id="iam",
                                   severity="extreme", recommendation="y").status_code, 400)
        self.post("/grc/risks", title="", control_id="iam", severity="high", recommendation="y")
        self.assertEqual(self.rows("SELECT COUNT(*) FROM risks")[0][0], 0)
        self.assertEqual(self.post("/grc/risks/999", status="closed",
                                   recommendation="y").status_code, 404)
        self.assertEqual(self.post("/grc/risks/1", status="deleted",
                                   recommendation="y").status_code, 400)

    def test_risk_update_requires_csrf(self):
        self.post("/grc/risks", title="t", control_id="iam", severity="low", recommendation="r")
        resp = self.client.post("/grc/risks/1", data={"status": "closed", "recommendation": "r"})
        self.assertEqual(resp.status_code, 400)

    def test_html_is_escaped(self):
        self.post("/grc/risks", title="<img src=x onerror=alert(1)>", control_id="iam",
                  severity="low", recommendation="r")
        html = self.client.get("/grc/risks").get_data(as_text=True)
        self.assertNotIn("<img src=x", html)


class TestGrcRoleIsolation(GrcTestCase):
    def test_soc_gets_403_on_every_grc_page(self):
        token = TOKEN_RE.search(self.soc.get("/soc/").get_data(as_text=True)).group(1)
        for path in ("/grc/", f"/grc/incidents/{self.top_id}", "/grc/risks", "/grc/requests"):
            self.assertEqual(self.soc.get(path).status_code, 403, path)
        for path in (f"/grc/incidents/{self.top_id}/requests", f"/grc/incidents/{self.top_id}/notes",
                     f"/grc/incidents/{self.top_id}/risks", "/grc/risks", "/grc/risks/1"):
            self.assertEqual(self.soc.post(path, data={"csrf_token": token}).status_code, 403, path)


class TestSchemaUpgrade(unittest.TestCase):
    def test_old_tasks_table_gets_new_columns(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "old.db")
            conn = sqlite3.connect(path)
            conn.execute("CREATE TABLE tasks (id INTEGER PRIMARY KEY, incident_id INTEGER,"
                         " request_text TEXT NOT NULL, technical_text TEXT NOT NULL,"
                         " status TEXT NOT NULL DEFAULT 'open', created_by INTEGER,"
                         " created_at TEXT, updated_by INTEGER, updated_at TEXT)")
            conn.execute("INSERT INTO tasks (request_text, technical_text) VALUES ('a', 'b')")
            conn.commit()
            conn.close()
            conn = connect(path)
            create_schema(conn)
            create_schema(conn)  # idempotent
            row = conn.execute("SELECT request_type, translation_source FROM tasks").fetchone()
            conn.close()
            self.assertEqual(tuple(row), ("other", "rules"))


if __name__ == "__main__":
    unittest.main()
