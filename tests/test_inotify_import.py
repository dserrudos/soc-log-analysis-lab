import json
import unittest

from soc_evidence_lab.inotify_import import parse_inotify


class InotifyImportTest(unittest.TestCase):
    def test_keeps_observed_actions_without_claiming_identity(self):
        base = {"source": "inotify", "time_utc": "2026-09-26T17:00:00+00:00", "host": "lab", "cookie": 0}
        rows = [
            {**base, "path": "/tmp/lab/old.txt", "event": "CREATE"},
            {**base, "path": "/tmp/lab/old.txt", "event": "MODIFY"},
            {**base, "path": "/tmp/lab/old.txt", "event": "MOVED_FROM", "cookie": 42},
            {**base, "path": "/tmp/lab/new.txt", "event": "MOVED_TO", "cookie": 42},
            {**base, "path": "/tmp/lab/new.txt", "event": "DELETE"},
        ]
        result = parse_inotify("\n".join(json.dumps(row) for row in rows))
        self.assertEqual([event["action"] for event in result["events"]], ["created", "modified", "renamed", "deleted"])
        self.assertEqual(result["events"][2]["previous_path"], "/tmp/lab/old.txt")
        self.assertTrue(all(event["actor"] == "No consta" for event in result["events"]))
