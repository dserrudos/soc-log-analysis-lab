import unittest
from pathlib import Path

from soc_evidence_lab.file_activity import parse_auditd


SAMPLE = Path(__file__).resolve().parents[1] / "src" / "soc_evidence_lab" / "web" / "sample-file-audit.log"


class FileActivityTest(unittest.TestCase):
    def test_sample_separates_actions_from_omissions(self) -> None:
        result = parse_auditd(SAMPLE.read_text(encoding="utf-8"))
        events = result["events"]
        self.assertEqual([event["action"] for event in events], ["created", "modified", "deleted", "renamed"])
        self.assertEqual([event["id"] for event in events], [
            "AUD-401-1727092801-100-0", "AUD-402-1727092868-200-0",
            "AUD-403-1727092952-300-0", "AUD-404-1727093100-400-1",
        ])
        self.assertEqual(events[0]["actor"], "UID 1000")
        self.assertIn("type=SYSCALL", events[2]["raw"])
        self.assertIn("type=PATH", events[2]["raw"])
        self.assertEqual(events[3]["previous_path"], "/home/ana/documentos/borrador.txt")
        self.assertEqual(events[3]["path"], "/home/ana/documentos/final.txt")
        self.assertEqual(len(result["skipped"]), 2)
        self.assertIn("no consta como exitosa", result["skipped"][0]["reason"])
        self.assertIn("no basta", result["skipped"][1]["reason"])
        self.assertEqual(result["range_utc"]["from"], "2024-09-23T12:00:01+00:00")

    def test_open_for_write_is_not_proof_of_modification(self) -> None:
        log = (
            'type=SYSCALL msg=audit(1727093000.000:9): syscall=257 success=yes auid=1000 uid=1000 comm="editor"\n'
            'type=PATH msg=audit(1727093000.000:9): item=0 name="/tmp/note" nametype=NORMAL\n'
        )
        self.assertEqual(parse_auditd(log)["events"], [])

    def test_failed_operation_is_not_reported(self) -> None:
        log = (
            'type=SYSCALL msg=audit(1727093000.000:9): syscall=263 success=no auid=1000 uid=1000 comm="rm"\n'
            'type=PATH msg=audit(1727093000.000:9): item=0 name="/tmp/note" nametype=DELETE\n'
        )
        self.assertEqual(parse_auditd(log)["events"], [])

    def test_numeric_syscall_from_other_architecture_is_not_guessed(self) -> None:
        log = (
            'type=SYSCALL msg=audit(1727093000.000:9): arch=c00000b7 syscall=263 success=yes auid=1000 uid=1000 comm="tool"\n'
            'type=PATH msg=audit(1727093000.000:9): item=0 name="/tmp/note" nametype=DELETE\n'
        )
        self.assertEqual(parse_auditd(log)["events"], [])

    def test_aarch64_unlink_is_supported(self) -> None:
        log = (
            'type=SYSCALL msg=audit(1727093000.000:9): arch=c00000b7 syscall=35 success=yes auid=1000 uid=1000 comm="rm"\n'
            'type=PATH msg=audit(1727093000.000:9): item=0 name="/tmp/note" nametype=DELETE\n'
        )
        self.assertEqual(parse_auditd(log)["events"][0]["action"], "deleted")

    def test_incomplete_rename_is_reported_as_omitted(self) -> None:
        log = (
            'type=SYSCALL msg=audit(1727093000.000:9): arch=c000003e syscall=316 success=yes auid=1000 uid=1000 comm="mv"\n'
            'type=PATH msg=audit(1727093000.000:9): item=0 name="/tmp/old" nametype=DELETE\n'
        )
        result = parse_auditd(log)
        self.assertEqual(result["events"], [])
        self.assertIn("Renombrado sin un par", result["skipped"][0]["reason"])

    def test_invalid_lines_are_counted(self) -> None:
        log = SAMPLE.read_text(encoding="utf-8") + "\nnot a log line\n"
        self.assertEqual(parse_auditd(log)["invalid_lines"], 1)

    def test_unrecognized_format_has_clear_error(self) -> None:
        with self.assertRaisesRegex(ValueError, "No se reconocen líneas auditd"):
            parse_auditd("not an audit log")


if __name__ == "__main__":
    unittest.main()
