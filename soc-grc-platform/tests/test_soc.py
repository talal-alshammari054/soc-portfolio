"""SOC interface tests: upload, incidents, tasks, roles and CSRF."""
import io
import sqlite3
import unittest

from app.incidents import create_task
from app.db import connect
from tests.test_auth import USERS, AuthTestCase


class SocTestCase(AuthTestCase):
    def setUp(self):
        super().setUp()
        self.login("soc_test", USERS["soc_test"][1])
        self.csrf = self.token("/soc/")

    def upload(self, name, data, token=None):
        return self.client.post("/soc/upload", data={
            "csrf_token": self.csrf if token is None else token,
            "logfile": (io.BytesIO(data), name),
        }, content_type="multipart/form-data")

    def rows(self, sql, params=()):
        conn = sqlite3.connect(self.db_path)
        try:
            return conn.execute(sql, params).fetchall()
        finally:
            conn.close()


class TestUpload(SocTestCase):
    def test_sample_creates_incidents_and_dashboard_lists_them(self):
        resp = self.client.post("/soc/sample", data={"csrf_token": self.csrf,
                                                    "sample": "auth_sample.csv"})
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(self.rows("SELECT COUNT(*) FROM incidents")[0][0], 3)
        html = self.client.get("/soc/").get_data(as_text=True)
        self.assertIn("203.0.113.45", html)
        self.assertIn("تم التحليل", html)

    def test_unknown_sample_rejected(self):
        resp = self.client.post("/soc/sample", data={"csrf_token": self.csrf,
                                                    "sample": "../../app/auth.py"})
        self.assertEqual(resp.status_code, 400)

    def test_upload_csv(self):
        body = "time,outcome,user,source_ip\n" + "\n".join(
            f"2026-12-19T14:0{i}:00,failure,sara,203.0.113.9" for i in range(6))
        self.assertEqual(self.upload("my log.csv", body.encode()).status_code, 302)
        self.assertEqual(self.rows("SELECT filename, fmt, events_parsed FROM uploads"),
                         [("my_log.csv", "csv", 6)])
        self.assertEqual(self.rows("SELECT kind FROM incidents"), [("brute_force",)])

    def test_raw_log_lines_are_not_stored(self):
        body = ("time,outcome,user,source_ip,note\n"
                "2026-12-19T03:00:00,success,khalid,192.0.2.7,UNIQUE-RAW-MARKER\n")
        self.upload("x.csv", body.encode())
        conn = sqlite3.connect(self.db_path)
        dump = "\n".join(conn.iterdump())
        conn.close()
        self.assertNotIn("UNIQUE-RAW-MARKER", dump)

    def test_bad_upload_shows_error_and_saves_nothing(self):
        resp = self.upload("x.exe", b"MZ")
        self.assertEqual(resp.status_code, 302)
        self.assertIn("غير مدعومة", self.client.get("/soc/").get_data(as_text=True))
        self.assertEqual(self.rows("SELECT COUNT(*) FROM uploads")[0][0], 0)

    def test_missing_file(self):
        resp = self.client.post("/soc/upload", data={"csrf_token": self.csrf})
        self.assertEqual(resp.status_code, 302)

    def test_upload_requires_csrf(self):
        self.assertEqual(self.upload("x.csv", b"time\n", token="").status_code, 400)

    def test_too_large_upload(self):
        self.app.config["MAX_CONTENT_LENGTH"] = 1024
        resp = self.upload("x.csv", b"a" * 4096)
        self.assertEqual(resp.status_code, 302)

    def test_html_in_log_is_escaped(self):
        body = ("time,outcome,user,source_ip\n"
                "2026-12-19T03:00:00,success,<script>alert(1)</script>,192.0.2.7\n")
        self.upload("x.csv", body.encode())
        incident_id = self.rows("SELECT id FROM incidents")[0][0]
        html = self.client.get(f"/soc/incidents/{incident_id}").get_data(as_text=True)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)


class TestIncidentPage(SocTestCase):
    def test_timeline_and_priority(self):
        self.client.post("/soc/sample", data={"csrf_token": self.csrf, "sample": "auth_sample.csv"})
        incident_id = self.rows("SELECT id FROM incidents ORDER BY priority DESC")[0][0]
        html = self.client.get(f"/soc/incidents/{incident_id}").get_data(as_text=True)
        for text in ("SRV-FILE01", "sara", "203.0.113.45", "T1110.001", "الخط الزمني"):
            self.assertIn(text, html)

    def test_missing_incident_404(self):
        self.assertEqual(self.client.get("/soc/incidents/999").status_code, 404)


class TestTasks(SocTestCase):
    def add_task(self):
        conn = connect(self.db_path)
        try:
            return create_task(conn, "نريد التأكد من حماية الحسابات.", "Enable MFA for VPN users.")
        finally:
            conn.close()

    def test_tasks_page_shows_both_texts(self):
        self.add_task()
        html = self.client.get("/soc/tasks").get_data(as_text=True)
        self.assertIn("Enable MFA for VPN users.", html)
        self.assertIn("نريد التأكد من حماية الحسابات.", html)

    def test_empty_tasks_page(self):
        self.assertEqual(self.client.get("/soc/tasks").status_code, 200)

    def test_status_update(self):
        task_id = self.add_task()
        resp = self.client.post(f"/soc/tasks/{task_id}/status",
                                data={"csrf_token": self.csrf, "status": "in_progress"})
        self.assertEqual(resp.status_code, 302)
        status, updated_by = self.rows("SELECT status, updated_by FROM tasks WHERE id = ?",
                                       (task_id,))[0]
        self.assertEqual(status, "in_progress")
        self.assertIsNotNone(updated_by)

    def test_invalid_status_and_missing_task(self):
        task_id = self.add_task()
        self.assertEqual(self.client.post(f"/soc/tasks/{task_id}/status", data={
            "csrf_token": self.csrf, "status": "deleted"}).status_code, 400)
        self.assertEqual(self.client.post("/soc/tasks/999/status", data={
            "csrf_token": self.csrf, "status": "done"}).status_code, 404)

    def test_status_update_requires_csrf(self):
        task_id = self.add_task()
        resp = self.client.post(f"/soc/tasks/{task_id}/status", data={"status": "done"})
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(self.rows("SELECT status FROM tasks")[0][0], "open")


class TestSocRoleIsolation(AuthTestCase):
    def test_grc_gets_403_on_every_soc_page(self):
        self.login("grc_test", USERS["grc_test"][1])
        token = self.token("/grc/")
        for path in ("/soc/", "/soc/tasks", "/soc/incidents/1"):
            self.assertEqual(self.client.get(path).status_code, 403, path)
        for path, data in (("/soc/upload", {}), ("/soc/sample", {"sample": "auth_sample.csv"}),
                           ("/soc/tasks/1/status", {"status": "done"})):
            data["csrf_token"] = token
            self.assertEqual(self.client.post(path, data=data).status_code, 403, path)

    def test_anonymous_redirected(self):
        for path in ("/soc/tasks", "/soc/incidents/1"):
            self.assertEqual(self.client.get(path).status_code, 302)


if __name__ == "__main__":
    unittest.main()
