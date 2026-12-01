import unittest
from pathlib import Path

from soc_evidence_lab.log_import import normalize_auditd, parse_linux_auth, parse_windows_evtx, parse_windows_xml


WEB = Path(__file__).resolve().parents[1] / "src" / "soc_evidence_lab" / "web"


class LogImportTest(unittest.TestCase):
    def test_linux_iso_auth_log_records_invalid_users_without_claiming_a_password_guess(self):
        text = ("2026-09-26T17:20:42.078571+00:00 lab-linux sshd[8875]: Invalid user soc_lab_invalid from 127.0.0.1 port 43912\n"
                "2026-09-26T17:20:42.092256+00:00 lab-linux sshd[8875]: Connection closed by invalid user soc_lab_invalid 127.0.0.1 port 43912 [preauth]\n")
        result = parse_linux_auth(text, year=2026, tz_name="UTC")
        self.assertEqual(len(result["events"]), 1)
        self.assertEqual(result["events"][0]["action"], "auth_failure")
        self.assertIn("antes de contraseña", result["events"][0]["detail"])
        self.assertEqual(len(result["skipped"]), 1)
        self.assertEqual(result["warnings"], [])
    def test_linux_auth_requires_explicit_year_and_timezone(self):
        text = (WEB / "sample-auth.log").read_text(encoding="utf-8")
        result = parse_linux_auth(text, year=2026, tz_name="Europe/Madrid")
        self.assertEqual([event["action"] for event in result["events"]], ["auth_failure"] * 3 + ["auth_success"])
        self.assertEqual(result["events"][0]["utc"], "2026-09-23T07:12:01+00:00")
        self.assertEqual(result["events"][0]["ip"], "203.0.113.44")
        with self.assertRaises(ValueError):
            parse_linux_auth(text, year=2026, tz_name="Not/AZone")

    def test_linux_auth_accepts_journalctl_lowercase_month(self):
        line = "sep 24 10:43:25 lab-host sshd[9187]: Accepted publickey for learner from 203.0.113.10 port 8548 ssh2"
        result = parse_linux_auth(line, year=2026, tz_name="UTC")
        self.assertEqual(len(result["events"]), 1)
        self.assertEqual(result["events"][0]["action"], "auth_success")

    def test_linux_auditd_normalizes_file_activity(self):
        result = normalize_auditd((WEB / "sample-file-audit.log").read_text(encoding="utf-8"))
        self.assertEqual([event["action"] for event in result["events"]], ["created", "modified", "deleted", "renamed"])
        self.assertTrue(all(event["platform"] == "Linux" for event in result["events"]))

    def test_windows_xml_auth_and_file_evidence(self):
        result = parse_windows_xml((WEB / "sample-windows.xml").read_text(encoding="utf-8"))
        self.assertEqual([event["action"] for event in result["events"]], ["auth_failure", "auth_success", "deleted", "write_access", "created_or_overwritten", "deleted"])
        deletion = result["events"][2]
        self.assertIn("4663 + 4660", deletion["detail"])
        self.assertIn("<", deletion["raw"])
        self.assertEqual(deletion["path"], "C:\\Users\\ana\\Documents\\informe.txt")

    def test_windows_delete_right_is_not_a_confirmed_delete(self):
        xml = (WEB / "sample-windows.xml").read_text(encoding="utf-8").replace("<EventID>4660</EventID>", "<EventID>9999</EventID>")
        result = parse_windows_xml(xml)
        self.assertIn("delete_access", [event["action"] for event in result["events"]])

    def test_rejects_entity_expansion_and_bad_evtx(self):
        with self.assertRaises(ValueError):
            parse_windows_xml('<!DOCTYPE a [<!ENTITY x "boom">]><Event>&x;</Event>')
        with self.assertRaises(ValueError):
            parse_windows_evtx(b"not an evtx")


if __name__ == "__main__":
    unittest.main()
