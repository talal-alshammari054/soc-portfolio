"""Phase 5: GRC report (PDF and printable HTML fallback)."""
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from app import report as report_mod
from app.db import connect, create_schema
from app.report import build_report, format_date, render_pdf, text_direction
from tests.test_grc import GrcTestCase

FONTS = Path(__file__).resolve().parent.parent / "static" / "fonts"
NOW = datetime(2026, 12, 20, 9, 30, tzinfo=timezone.utc)


class TestHelpers(unittest.TestCase):
    def test_format_date(self):
        self.assertEqual(format_date("2026-12-18T02:10:00+03:00", "ar"), "18 ديسمبر 2026")
        self.assertEqual(format_date("2026-01-05", "en"), "5 Jan 2026")

    def test_text_direction(self):
        self.assertEqual(text_direction("تفعيل MFA"), "rtl")
        self.assertEqual(text_direction("MFA تفعيل"), "ltr")
        self.assertEqual(text_direction("#12 · 2026"), None)

    def test_fonts_and_licenses_are_bundled(self):
        for name in ("NotoNaskhArabic-Regular.ttf", "NotoNaskhArabic-Bold.ttf",
                     "NotoSans-Regular.ttf", "NotoSans-Bold.ttf"):
            self.assertTrue((FONTS / name).is_file(), name)
        for name in ("OFL-NotoNaskhArabic.txt", "OFL-NotoSans.txt"):
            self.assertIn("SIL Open Font License", (FONTS / name).read_text(encoding="utf-8"))
        self.assertTrue(report_mod.pdf_available())


class TestEmptyReport(unittest.TestCase):
    def test_empty_database(self):
        with tempfile.TemporaryDirectory() as tmp:
            conn = connect(str(Path(tmp) / "e.db"))
            create_schema(conn)
            for lang in ("ar", "en"):
                data = build_report(conn, lang, now=NOW)
                self.assertEqual((data["incidents"], data["risks"], data["period"]), ([], [], None))
                self.assertTrue(render_pdf(data).startswith(b"%PDF"))
            conn.close()


class ReportTestCase(GrcTestCase):
    def setUp(self):
        super().setUp()
        self.post(f"/grc/incidents/{self.top_id}/requests", request_type="enable_mfa")
        self.post(f"/grc/incidents/{self.top_id}/risks", title="سرقة بيانات دخول",
                  control_id="iam", severity="critical", recommendation="Enable MFA within a week.")

    def data(self, lang):
        conn = connect(self.db_path)
        try:
            return build_report(conn, lang, now=NOW)
        finally:
            conn.close()


class TestReportData(ReportTestCase):
    def test_content_comes_from_stored_plain_language(self):
        data = self.data("ar")
        top = data["incidents"][0]
        stored = self.rows("SELECT summary FROM incident_business WHERE incident_id = ?"
                           " AND lang = 'ar'", (self.top_id,))[0][0]
        self.assertEqual(top["summary"], stored)
        self.assertEqual(top["requests"][0]["status_label"], "مفتوحة")
        self.assertIn("التحقق متعدد العوامل", top["requests"][0]["label"])
        self.assertEqual(data["risks"][0]["control"], "إدارة الهوية والوصول")
        self.assertEqual(data["period"], ("18 ديسمبر 2026", "19 ديسمبر 2026"))
        self.assertEqual(data["generated"], "20 ديسمبر 2026")
        self.assertEqual(len(data["incidents"]), 3)

    def test_english(self):
        data = self.data("en")
        self.assertTrue(data["incidents"][0]["summary"].startswith(f"Incident #{self.top_id}:"))
        self.assertEqual(data["generated"], "20 Dec 2026 09:30 UTC")

    def test_no_technical_or_raw_details(self):
        flat = repr(self.data("ar")) + repr(self.data("en"))
        for token in ("4625", "T1110", "0xc000006a", "203.0.113.45", "SRV-FILE01"):
            self.assertNotIn(token, flat)

    def test_report_does_not_recompute_translations(self):
        boom = AssertionError("recomputed")
        with mock.patch("app.translation.incident_to_business", side_effect=boom), \
                mock.patch("app.incidents.build_incident_translations", side_effect=boom):
            self.assertEqual(len(self.data("ar")["incidents"]), 3)

    def test_pdf_bytes_both_languages(self):
        for lang in ("ar", "en"):
            pdf = render_pdf(self.data(lang))
            self.assertTrue(pdf.startswith(b"%PDF"))
            self.assertIn(b"NotoNaskhArabic", pdf)  # Arabic font embedded
            self.assertIn(b"NotoSans", pdf)         # Latin fallback embedded
            self.assertGreater(len(pdf), 10_000)


class TestReportRoutes(ReportTestCase):
    def test_html_report(self):
        resp = self.client.get("/grc/report")
        html = resp.get_data(as_text=True)
        self.assertEqual(resp.status_code, 200)
        for text in ("تقرير الحوادث والمخاطر", f"الحادثة رقم #{self.top_id}", "سرقة بيانات دخول",
                     "window.print()", "/grc/report.pdf"):
            self.assertIn(text, html)

    def test_pdf_download(self):
        resp = self.client.get("/grc/report.pdf")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.mimetype, "application/pdf")
        self.assertIn('attachment; filename="grc-report-ar.pdf"', resp.headers["Content-Disposition"])
        self.assertEqual(resp.headers["Cache-Control"], "no-store")
        self.assertTrue(resp.data.startswith(b"%PDF"))

    def test_english_pdf_name(self):
        self.client.post("/lang/en", data={"csrf_token": self.csrf, "next": "/grc/"})
        resp = self.client.get("/grc/report.pdf")
        self.assertIn("grc-report-en.pdf", resp.headers["Content-Disposition"])

    def test_falls_back_to_html_when_pdf_libraries_missing(self):
        with mock.patch("app.report.pdf_available", return_value=False):
            resp = self.client.get("/grc/report.pdf")
            self.assertEqual(resp.status_code, 302)
            self.assertTrue(resp.headers["Location"].endswith("/grc/report"))
            html = self.client.get("/grc/report").get_data(as_text=True)
        self.assertIn("نسخة HTML قابلة للطباعة", html)
        self.assertNotIn("/grc/report.pdf", html)  # no download button without PDF support

    def test_falls_back_to_html_when_pdf_fails(self):
        with mock.patch("app.report.render_pdf", side_effect=RuntimeError("font error")), \
                self.assertLogs("app.grc", level="ERROR"):
            resp = self.client.get("/grc/report.pdf")
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(resp.headers["Location"].endswith("/grc/report"))

    def test_soc_cannot_get_the_report(self):
        self.assertEqual(self.soc.get("/grc/report").status_code, 403)
        self.assertEqual(self.soc.get("/grc/report.pdf").status_code, 403)

    def test_anonymous_redirected(self):
        anon = self.app.test_client()
        self.assertEqual(anon.get("/grc/report.pdf").status_code, 302)


if __name__ == "__main__":
    unittest.main()
