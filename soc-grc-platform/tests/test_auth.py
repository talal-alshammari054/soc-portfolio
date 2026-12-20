"""Auth, roles, CSRF and language tests. Run from soc-grc-platform:
    python -m unittest discover -s tests -t .
"""
import re
import sqlite3
import tempfile
import unittest
from pathlib import Path

from app import create_app
from app.auth import create_user
from app.db import connect, create_schema
from seed import SeedRefused, seed

TOKEN_RE = re.compile(r'name="csrf_token" value="([^"]+)"')

USERS = {
    "soc_test": ("soc", "soc-test-pass-1"),
    "grc_test": ("grc", "grc-test-pass-1"),
}


class AuthTestCase(unittest.TestCase):
    app_env = "development"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.tmp.name) / "test.db")
        conn = connect(self.db_path)
        create_schema(conn)
        for name, (role, password) in USERS.items():
            create_user(conn, name, password, role)
        create_user(conn, "demo_soc", "soc-demo-only", "soc", is_demo=True)
        conn.close()
        self.app = create_app({
            "TESTING": True,
            "APP_ENV": self.app_env,
            "SECRET_KEY": "test-only-secret",
            "DATABASE": self.db_path,
            "SESSION_COOKIE_SECURE": False,
        })
        self.client = self.app.test_client()

    def tearDown(self):
        self.tmp.cleanup()

    def token(self, path="/login"):
        match = TOKEN_RE.search(self.client.get(path).get_data(as_text=True))
        self.assertIsNotNone(match, "page has no CSRF token")
        return match.group(1)

    def login(self, username, password, next_path=None):
        url = "/login" + (f"?next={next_path}" if next_path else "")
        return self.client.post(url, data={
            "username": username, "password": password, "csrf_token": self.token(),
        })


class TestLogin(AuthTestCase):
    def test_login_page_renders_arabic_rtl_by_default(self):
        html = self.client.get("/login").get_data(as_text=True)
        self.assertIn('dir="rtl"', html)
        self.assertIn('lang="ar"', html)

    def test_soc_login_redirects_to_soc(self):
        resp = self.login("soc_test", USERS["soc_test"][1])
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(resp.headers["Location"].endswith("/soc/"))

    def test_grc_login_redirects_to_grc(self):
        resp = self.login("grc_test", USERS["grc_test"][1])
        self.assertTrue(resp.headers["Location"].endswith("/grc/"))

    def test_wrong_password_rejected(self):
        resp = self.login("soc_test", "wrong-password")
        self.assertEqual(resp.status_code, 401)
        self.assertEqual(self.client.get("/soc/").status_code, 302)

    def test_unknown_user_rejected(self):
        self.assertEqual(self.login("nobody", "whatever").status_code, 401)

    def test_open_redirect_blocked(self):
        resp = self.login("soc_test", USERS["soc_test"][1], next_path="https://evil.example/")
        self.assertTrue(resp.headers["Location"].endswith("/soc/"))

    def test_logout_clears_session(self):
        self.login("soc_test", USERS["soc_test"][1])
        token = self.token("/soc/")
        self.client.post("/logout", data={"csrf_token": token})
        resp = self.client.get("/soc/")
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login", resp.headers["Location"])

    def test_passwords_are_hashed(self):
        conn = sqlite3.connect(self.db_path)
        rows = conn.execute("SELECT username, password_hash FROM users").fetchall()
        conn.close()
        for username, stored in rows:
            self.assertNotIn(USERS.get(username, ("", "soc-demo-only"))[1], stored)
            self.assertRegex(stored, r"^(scrypt|pbkdf2)")


class TestRoles(AuthTestCase):
    def test_anonymous_redirected_to_login(self):
        for path in ("/soc/", "/grc/"):
            resp = self.client.get(path)
            self.assertEqual(resp.status_code, 302)
            self.assertIn("/login", resp.headers["Location"])

    def test_soc_cannot_open_grc(self):
        self.login("soc_test", USERS["soc_test"][1])
        self.assertEqual(self.client.get("/soc/").status_code, 200)
        self.assertEqual(self.client.get("/grc/").status_code, 403)

    def test_grc_cannot_open_soc(self):
        self.login("grc_test", USERS["grc_test"][1])
        self.assertEqual(self.client.get("/grc/").status_code, 200)
        self.assertEqual(self.client.get("/soc/").status_code, 403)

    def test_demo_user_works_in_development(self):
        self.assertEqual(self.login("demo_soc", "soc-demo-only").status_code, 302)


class TestProductionBlocksDemo(AuthTestCase):
    app_env = "production"

    def test_demo_user_blocked_in_production(self):
        self.assertEqual(self.login("demo_soc", "soc-demo-only").status_code, 401)

    def test_real_user_still_works_in_production(self):
        self.assertEqual(self.login("soc_test", USERS["soc_test"][1]).status_code, 302)

    def test_production_requires_secret_key(self):
        with self.assertRaises(RuntimeError):
            create_app({"APP_ENV": "production", "SECRET_KEY": None,
                        "DATABASE": self.db_path})


class TestCsrf(AuthTestCase):
    def test_login_without_token_rejected(self):
        self.client.get("/login")
        resp = self.client.post("/login", data={
            "username": "soc_test", "password": USERS["soc_test"][1],
        })
        self.assertEqual(resp.status_code, 400)

    def test_login_with_wrong_token_rejected(self):
        self.client.get("/login")
        resp = self.client.post("/login", data={
            "username": "soc_test", "password": USERS["soc_test"][1],
            "csrf_token": "forged",
        })
        self.assertEqual(resp.status_code, 400)

    def test_logout_without_token_rejected(self):
        self.login("soc_test", USERS["soc_test"][1])
        self.assertEqual(self.client.post("/logout").status_code, 400)
        self.assertEqual(self.client.get("/soc/").status_code, 200)


class TestLanguage(AuthTestCase):
    def test_switch_to_english_and_back(self):
        token = self.token()
        self.client.post("/lang/en", data={"csrf_token": token, "next": "/login"})
        html = self.client.get("/login").get_data(as_text=True)
        self.assertIn('dir="ltr"', html)
        self.assertIn("Log in", html)
        self.client.post("/lang/ar", data={"csrf_token": token, "next": "/login"})
        self.assertIn('dir="rtl"', self.client.get("/login").get_data(as_text=True))

    def test_language_kept_after_login(self):
        self.client.post("/lang/en", data={"csrf_token": self.token(), "next": "/login"})
        self.login("soc_test", USERS["soc_test"][1])
        self.assertIn('lang="en"', self.client.get("/soc/").get_data(as_text=True))

    def test_lang_next_cannot_leave_site(self):
        resp = self.client.post("/lang/en", data={
            "csrf_token": self.token(), "next": "//evil.example/",
        })
        self.assertNotIn("evil", resp.headers["Location"])


class TestSeed(unittest.TestCase):
    def test_seed_refused_outside_development(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "seed.db"
            for env in ({}, {"APP_ENV": "production"}):
                with self.assertRaises(SeedRefused):
                    seed(db_path, env)
            self.assertFalse(db_path.exists())

    def test_seed_creates_demo_users_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "seed.db"
            env = {"APP_ENV": "development"}
            self.assertEqual(seed(db_path, env), ["soc_analyst", "grc_officer"])
            self.assertEqual(seed(db_path, env), [])
            conn = sqlite3.connect(db_path)
            rows = conn.execute("SELECT username, role, is_demo FROM users ORDER BY id").fetchall()
            conn.close()
            self.assertEqual(rows, [("soc_analyst", "soc", 1), ("grc_officer", "grc", 1)])


if __name__ == "__main__":
    unittest.main()
