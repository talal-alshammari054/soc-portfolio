"""Static GitHub Pages demo (build_demo.py)."""
import html
import re
import tempfile
import unittest
from pathlib import Path

from build_demo import MARKER, build, prepare_out_dir, static_target, to_static

RFC5737 = re.compile(r"^(192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}$")


class TestDemoBuild(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.out = Path(cls.tmp.name) / "demo"
        cls.written = build(cls.out)
        cls.pages = sorted(cls.out.rglob("*.html"))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def text(self, rel):
        return (self.out / rel).read_text(encoding="utf-8")

    def test_required_pages_in_both_languages(self):
        for lang in ("ar", "en"):
            for name in ("soc.html", "soc-incident-1.html", "grc.html", "grc-incident-1.html",
                         "grc-risks.html", "grc-report.html", "soc-tasks.html",
                         "grc-requests.html", "report.pdf"):
                self.assertTrue((self.out / lang / name).is_file(), f"{lang}/{name}")
        self.assertTrue((self.out / "index.html").is_file())
        self.assertTrue((self.out / "assets" / "style.css").is_file())

    def test_banner_on_every_page(self):
        for page in self.pages:
            text = page.read_text(encoding="utf-8")
            self.assertIn('class="demo-banner"', text, page.name)
            self.assertIn("Demo with fictional data", text, page.name)
            self.assertIn("عرض تجريبي ببيانات وهمية", text, page.name)

    def test_no_server_features_left(self):
        for page in self.pages:
            text = page.read_text(encoding="utf-8")
            for pattern in (r"csrf", r'method="post"', r"\baction=", r'(href|src)="/',
                            r'class="flash', r"<script\b"):
                self.assertIsNone(re.search(pattern, text), f"{page.name}: {pattern}")

    def test_no_external_resources(self):
        for page in list(self.pages) + list(self.out.rglob("*.css")):
            text = page.read_text(encoding="utf-8")
            self.assertIsNone(re.search(r'src="https?://|@import|url\(\s*["\']?https?:', text), page.name)
            for url in re.findall(r'href="(https?://[^"]+)"', text):
                self.assertTrue(url.startswith("https://attack.mitre.org/"), url)  # plain links only

    def test_every_local_link_resolves(self):
        for page in self.pages:
            for url in re.findall(r'(?:href|src)="([^"#]+)"', page.read_text(encoding="utf-8")):
                url = html.unescape(url)
                if url.startswith("http"):
                    continue
                self.assertTrue((page.parent / url).resolve().is_file(), f"{page}: {url}")

    def test_forms_are_disabled(self):
        text = self.text("ar/grc-incident-1.html")
        forms = re.findall(r"<form\b[^>]*>\s*<fieldset disabled>", text)
        self.assertEqual(len(forms), text.count("<form"))
        self.assertGreater(len(forms), 0)

    def test_direction_and_language_switch(self):
        self.assertIn('dir="rtl"', self.text("ar/grc.html"))
        self.assertIn('dir="ltr"', self.text("en/grc.html"))
        self.assertIn('href="../en/grc-risks.html"', self.text("ar/grc-risks.html"))
        self.assertIn('href="../ar/grc-risks.html"', self.text("en/grc-risks.html"))

    def test_demo_content(self):
        self.assertIn("الحادثة رقم #1", self.text("ar/grc.html"))
        self.assertIn("Incident #1", self.text("en/grc.html"))
        risks = self.text("en/grc-risks.html")
        self.assertIn("No central log storage", risks)
        self.assertIn('<option value="accepted" selected>', risks)
        tasks = self.text("ar/soc-tasks.html")
        for status in ("open", "in_progress", "done"):
            self.assertIn(f"badge-task-{status}", tasks)
        self.assertIn("الحساب sara يخص الإدارة المالية", self.text("ar/soc-incident-1.html"))
        self.assertIn('href="report.pdf"', self.text("en/grc-report.html"))
        for lang in ("ar", "en"):
            self.assertTrue((self.out / lang / "report.pdf").read_bytes().startswith(b"%PDF"))

    def test_only_documentation_ips(self):
        for page in self.pages:
            for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", page.read_text(encoding="utf-8")):
                self.assertRegex(ip, RFC5737, page.name)

    def test_no_personal_or_session_data(self):
        for page in self.pages:
            text = page.read_text(encoding="utf-8")
            for pattern in (r"[\w.-]+@[\w-]+\.[a-z]{2,}", r"C:\\Users", r"/home/",
                            r"demo-only", r"password_hash"):
                self.assertIsNone(re.search(pattern, text, re.I), f"{page.name}: {pattern}")


class TestDemoSafety(unittest.TestCase):
    def test_refuses_to_replace_a_folder_it_did_not_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "keep.txt").write_text("important", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                prepare_out_dir(tmp)
            self.assertTrue((Path(tmp) / "keep.txt").exists())

    def test_replaces_an_earlier_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "demo"
            prepare_out_dir(out)
            (out / "old.html").write_text("old", encoding="utf-8")
            prepare_out_dir(out)
            self.assertFalse((out / "old.html").exists())
            self.assertTrue((out / MARKER).exists())

    def test_unknown_internal_link_fails_the_build(self):
        with self.assertRaises(ValueError):
            static_target("/admin")
        with self.assertRaises(ValueError):
            to_static('<html><body><a href="/soc/upload">x</a></body></html>', "en", "x.html")


if __name__ == "__main__":
    unittest.main()
