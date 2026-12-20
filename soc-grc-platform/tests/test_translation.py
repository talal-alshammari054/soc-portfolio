"""Rule-based SOC <-> GRC translation and control mapping."""
import json
import re
import unittest

from app.translation import (
    INCIDENT_TEMPLATES, REQUEST_TYPES, all_controls, controls_for, incident_to_business,
    load_controls, request_to_technical,
)

INCIDENT = {
    "id": 12, "kind": "brute_force", "priority_level": "high", "users": ["sara"],
    "ips": ["203.0.113.45"], "hosts": ["SRV-FILE01"], "location": "Hosting provider (Netherlands)",
    "first_seen": "2026-12-19T02:10:02+03:00", "last_seen": "2026-12-19T02:17:10+03:00",
    "alert_kinds": ["brute_force", "off_hours_logon"],
}


class TestControls(unittest.TestCase):
    def test_three_general_domains_without_numbers(self):
        ids = [c["id"] for c in all_controls()]
        self.assertEqual(ids, ["iam", "logging", "incident"])
        text = json.dumps(load_controls()[0], ensure_ascii=False)
        # no invented control numbers such as 2-2-1
        self.assertIsNone(re.search(r"\b\d+-\d+(-\d+)?\b", text))
        self.assertIn("reviewed against the official", load_controls()[0]["_note"])

    def test_every_detection_kind_is_mapped(self):
        mapping = load_controls()[0]["mapping"]
        for kind in INCIDENT_TEMPLATES:
            self.assertIn(kind, mapping, kind)
            self.assertTrue(controls_for(kind))

    def test_unknown_kind_falls_back_to_incident_management(self):
        self.assertEqual([c["id"] for c in controls_for("something_new")], ["incident"])


class TestSocToGrc(unittest.TestCase):
    def test_arabic_sentence_matches_spec_style(self):
        b = incident_to_business(INCIDENT, "ar")
        self.assertEqual(
            b["summary"],
            "الحادثة رقم #12: محاولات دخول غير مصرح بها متكررة على حساب (sara)، "
            "وتخالف ضابط إدارة الهوية والوصول. الخطورة: عالية.")
        self.assertEqual(b["incident_id"], 12)
        self.assertEqual(b["control_ids"], ["iam", "logging"])
        self.assertEqual(b["related"], ["دخول في وقت غير معتاد"])
        self.assertEqual(b["source"], "rules")

    def test_english(self):
        b = incident_to_business(INCIDENT, "en")
        self.assertTrue(b["summary"].startswith("Incident #12: repeated unauthorised logon attempts"))
        self.assertIn("Severity: High.", b["summary"])

    def test_many_accounts_and_location(self):
        inc = dict(INCIDENT, kind="unusual_location", users=["a", "b", "c"], priority_level="critical")
        b = incident_to_business(inc, "ar")
        self.assertIn("3 حسابات", b["summary"])
        self.assertIn("Netherlands", b["summary"])
        self.assertIn("حرجة", b["summary"])

    def test_every_kind_in_both_languages(self):
        for kind in INCIDENT_TEMPLATES:
            for lang in ("ar", "en"):
                b = incident_to_business(dict(INCIDENT, kind=kind), lang)
                self.assertIn("#12", b["summary"])
                self.assertTrue(b["why"] and b["action"])

    def test_business_text_has_no_raw_technical_noise(self):
        b = incident_to_business(INCIDENT, "ar")
        for token in ("4625", "T1110", "203.0.113.45"):
            self.assertNotIn(token, b["summary"] + b["why"] + b["action"])


class TestGrcToSoc(unittest.TestCase):
    def test_every_request_type_produces_numbered_steps(self):
        for key in REQUEST_TYPES:
            text = request_to_technical(key, INCIDENT, note="please check")
            self.assertTrue(text.startswith("1. "), key)

    def test_mfa_and_lockout_and_review(self):
        self.assertIn("sara", request_to_technical("enable_mfa", INCIDENT))
        lockout = request_to_technical("lockout_policy", INCIDENT)
        self.assertIn("threshold = 5", lockout)
        self.assertIn("SRV-FILE01", lockout)
        review = request_to_technical("review_logs", INCIDENT)
        self.assertIn("4625", review)
        self.assertIn("2026-12-19 02:10:02", review)
        self.assertIn("incident #12", review)

    def test_note_with_braces_is_not_formatted(self):
        text = request_to_technical("other", INCIDENT, note="check {users} and {0}")
        self.assertIn("check {users} and {0}", text)

    def test_unknown_type_rejected(self):
        with self.assertRaises(ValueError):
            request_to_technical("drop_tables", INCIDENT)

    def test_missing_scope_is_explicit(self):
        self.assertIn("(not specified)", request_to_technical("block_source", {"id": 3}))


if __name__ == "__main__":
    unittest.main()
