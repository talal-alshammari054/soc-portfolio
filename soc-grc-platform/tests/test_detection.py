"""Parsing, detection, priority and incident-grouping tests (no Flask needed)."""
import unittest
from datetime import datetime, timedelta
from pathlib import Path

from app import detection
from app.detection import Locator, analyze, priority_level, score_alert, time_band
from app.la_bridge import LA_PATH, la
from app.log_parsers import LOG_TZ, LogParseError, parse_text_line, parse_upload

SAMPLES = Path(__file__).resolve().parent.parent / "sample_logs"

LOCATOR = Locator({
    "home_countries": ["SA"],
    "networks": [
        {"cidr": "192.0.2.0/24", "country": "SA", "city": "Riyadh", "label": "Office"},
        {"cidr": "203.0.113.0/24", "country": "NL", "city": "Amsterdam", "label": "Abroad"},
    ],
})


def csv_upload(rows):
    header = "time,outcome,user,source_ip,host,logon_type\n"
    return parse_upload("t.csv", (header + "\n".join(rows)).encode()).events


def failures(n, start="2026-12-19T14:00:00", step=60, ip="203.0.113.9", user="sara"):
    t0 = datetime.fromisoformat(start)
    return [f"{(t0 + timedelta(seconds=i * step)).isoformat()},failure,{user},{ip},WS-01,10"
            for i in range(n)]


def kinds(result):
    return sorted(a["kind"] for inc in result["incidents"] for a in inc["alerts"])


class TestBridge(unittest.TestCase):
    def test_reuses_login_analyzer_thresholds(self):
        self.assertEqual(detection.BRUTE_FORCE_THRESHOLD, 5)
        self.assertEqual(detection.BRUTE_FORCE_WINDOW, timedelta(minutes=10))
        self.assertEqual(detection.OFF_HOURS, (0, 5))
        self.assertTrue(hasattr(la, "detect_brute_force"))

    def test_no_bytecode_written_into_login_analyzer(self):
        self.assertFalse((LA_PATH.parent / "__pycache__").exists())


class TestParsers(unittest.TestCase):
    def test_csv_outcome_and_timezone(self):
        events = csv_upload(["2026-12-19 02:10:00,failed,sara,203.0.113.9,WS-01,10"])
        self.assertEqual(events[0].event_id, 4625)
        self.assertEqual(events[0].time.utcoffset(), timedelta(hours=3))
        self.assertEqual(events[0].time.hour, 2)

    def test_utc_time_converted_to_log_timezone(self):
        events = csv_upload(["2026-12-18T23:30:00Z,success,sara,192.0.2.5,WS-01,2"])
        self.assertEqual((events[0].time.day, events[0].time.hour), (19, 2))
        self.assertEqual(events[0].time.tzinfo, LOG_TZ)

    def test_json_list_and_events_key(self):
        for body in ('[{"time":"2026-12-19T10:00:00","event_id":4624,"user":"a","ip":"192.0.2.1"}]',
                     '{"events":[{"time":"2026-12-19T10:00:00","outcome":"ok","user":"a"}]}'):
            result = parse_upload("x.json", body.encode())
            self.assertEqual(result.events[0].event_id, 4624)

    def test_text_formats(self):
        sshd = parse_text_line("2026-12-21T01:02:11+03:00 sshd: Failed password for invalid user "
                               "root from 203.0.113.20 port 5 ssh2")
        self.assertEqual((sshd.event_id, sshd.user, sshd.source_ip), (4625, "root", "203.0.113.20"))
        kv = parse_text_line("2026-12-21 08:15:00 LOGIN_SUCCESS user=noura src=192.0.2.21 host=WS-02")
        self.assertEqual((kv.event_id, kv.user, kv.workstation), (4624, "noura", "WS-02"))
        self.assertIsNone(parse_text_line("no timestamp here"))

    def test_unreadable_rows_are_skipped_and_counted(self):
        body = "time,outcome,user\n2026-12-19T10:00:00,success,a\nnot-a-time,success,b\n2026-12-19T10:00:00,maybe,c\n"
        result = parse_upload("x.csv", body.encode())
        self.assertEqual((len(result.events), result.skipped), (1, 2))

    def test_rejected_uploads(self):
        cases = {
            ("x.exe", b"MZ"): "bad_extension",
            ("x.csv", b""): "empty_file",
            ("x.csv", "\u0000".encode("utf-16")): "not_utf8",
            ("x.json", b"{not json"): "bad_json",
            ("x.xml", b'<!DOCTYPE x [<!ENTITY a "b">]><Events/>'): "xml_dtd",
            ("x.csv", b"time,outcome\nbad,bad\n"): "no_events",
        }
        for (name, data), code in cases.items():
            with self.subTest(name=name):
                with self.assertRaises(LogParseError) as ctx:
                    parse_upload(name, data)
                self.assertEqual(str(ctx.exception), code)

    def test_login_analyzer_xml_sample_is_accepted(self):
        data = (LA_PATH.parent / "sample_events.xml").read_bytes()
        result = analyze(parse_upload("sample_events.xml", data).events, LOCATOR)
        self.assertIn("brute_force", kinds(result))
        self.assertIn("log_cleared", kinds(result))


class TestDetections(unittest.TestCase):
    def test_brute_force_threshold_is_five_in_ten_minutes(self):
        self.assertNotIn("brute_force", kinds(analyze(csv_upload(failures(4)), LOCATOR)))
        self.assertIn("brute_force", kinds(analyze(csv_upload(failures(5)), LOCATOR)))
        # 5 failures spread over 20 minutes: never 5 inside one 10-minute window
        self.assertNotIn("brute_force", kinds(analyze(csv_upload(failures(5, step=300)), LOCATOR)))

    def test_off_hours_is_midnight_to_five(self):
        for hour, expected in ((0, True), (4, True), (5, False), (23, False)):
            rows = [f"2026-12-19T{hour:02d}:30:00,success,khalid,192.0.2.7,WS-07,10"]
            with self.subTest(hour=hour):
                self.assertEqual("off_hours_logon" in kinds(analyze(csv_upload(rows), LOCATOR)),
                                 expected)

    def test_unusual_location_only_for_successful_foreign_logons(self):
        rows = ["2026-12-19T14:00:00,success,faisal,203.0.113.70,WS-04,10",
                "2026-12-19T14:05:00,success,faisal,203.0.113.70,WS-04,10",
                "2026-12-19T14:10:00,success,noura,192.0.2.21,WS-02,2",
                "2026-12-19T14:20:00,failure,ahmed,203.0.113.80,WS-01,2",
                "2026-12-19T14:30:00,success,ahmed,198.51.100.1,WS-01,2"]  # not in the test map
        result = analyze(csv_upload(rows), LOCATOR)
        self.assertEqual(kinds(result), ["unusual_location"])
        alert = result["incidents"][0]["alerts"][0]
        self.assertEqual((alert["users"], alert["count"]), (["faisal"], 2))

    def test_real_location_file_loads(self):
        locator = Locator.from_file()
        self.assertTrue(locator.is_unusual("203.0.113.45"))
        self.assertFalse(locator.is_unusual("192.0.2.10"))
        self.assertIsNone(locator.locate("not-an-ip"))


class TestPriority(unittest.TestCase):
    def _alert(self, kind, n, hour):
        t0 = datetime(2026, 12, 19, hour, 0, tzinfo=LOG_TZ)
        evs = [la.SecurityEvent(event_id=4625, time=t0 + timedelta(seconds=i)) for i in range(n)]
        return la.Alert(kind=kind, severity="HIGH", title="", mitre=[], events=evs)

    def test_score_adds_type_frequency_and_time(self):
        score, factors = score_alert(self._alert("brute_force", 8, 2))
        self.assertEqual([f["points"] for f in factors], [35, 24, 20])
        self.assertEqual(score, 79)
        self.assertEqual(priority_level(score), "critical")

    def test_more_events_and_night_raise_priority(self):
        day = score_alert(self._alert("brute_force", 5, 14))[0]
        night = score_alert(self._alert("brute_force", 5, 2))[0]
        more = score_alert(self._alert("brute_force", 10, 14))[0]
        self.assertLess(day, night)
        self.assertLess(day, more)

    def test_score_is_capped_at_100(self):
        self.assertEqual(score_alert(self._alert("log_cleared", 50, 1))[0], 100)

    def test_time_bands(self):
        self.assertEqual(time_band(datetime(2026, 1, 1, 3)), "off_hours")
        self.assertEqual(time_band(datetime(2026, 1, 1, 21)), "after_hours")
        self.assertEqual(time_band(datetime(2026, 1, 1, 10)), "business_hours")


class TestIncidents(unittest.TestCase):
    def test_csv_sample_scenario(self):
        data = (SAMPLES / "auth_sample.csv").read_bytes()
        result = analyze(parse_upload("auth_sample.csv", data).events)
        top = result["incidents"][0]
        self.assertEqual(top["source_ip"], "203.0.113.45")
        self.assertEqual(top["priority_level"], "critical")
        self.assertEqual(sorted(a["kind"] for a in top["alerts"]),
                         ["brute_force", "off_hours_logon", "success_after_failures",
                          "unusual_location"])
        self.assertEqual(top["users"], ["sara"])
        self.assertEqual(top["hosts"], ["SRV-FILE01"])
        times = [e["time"] for e in top["timeline"]]
        self.assertEqual(times, sorted(times))
        self.assertEqual(top["event_count"], 9)  # 8 failures + 1 success, no duplicates
        priorities = [i["priority"] for i in result["incidents"]]
        self.assertEqual(priorities, sorted(priorities, reverse=True))

    def test_all_samples_produce_incidents(self):
        for name in ("auth_sample.csv", "auth_sample.json", "auth_sample.txt"):
            with self.subTest(name=name):
                result = analyze(parse_upload(name, (SAMPLES / name).read_bytes()).events)
                self.assertGreater(len(result["incidents"]), 0)

    def test_normal_activity_creates_no_incident(self):
        rows = ["2026-12-19T09:00:00,success,ahmed,192.0.2.10,WS-01,2",
                "2026-12-19T09:05:00,failure,ahmed,192.0.2.10,WS-01,2"]
        self.assertEqual(analyze(csv_upload(rows), LOCATOR)["incidents"], [])


if __name__ == "__main__":
    unittest.main()
