import unittest

from soc_evidence_lab.missions import build_mission, review_mission


def submission(system):
    windows = system == "windows"
    return {
        "mission_id": system + "-workshop", "decision": "close" if windows else "escalate",
        "evidence_ids": ["WIN-02", "WIN-03"] if windows else ["LIN-A02", "LIN-F01"],
        "document_ids": ["DOC-01", "DOC-02"],
        "answers": {"account": "1", "proof": "2", "context": "0" if windows else "1"},
        "rationale": "Los eventos y DOC-01 y DOC-02 justifican aplicar el criterio del ejercicio.",
    }


class WorkshopTest(unittest.TestCase):
    def test_parsed_evidence_and_context_are_coherent(self):
        windows = build_mission("windows-workshop")
        self.assertEqual([e["action"] for e in windows["events"]], ["auth_failure", "auth_success", "deleted"])
        deleted = windows["events"][-1]
        self.assertIn("4660", deleted["raw"])
        self.assertIn(deleted["path"], windows["learning"]["documents"][0]["text"])
        linux = build_mission("linux-workshop")
        by_id = {e["id"]: e for e in linux["events"]}
        self.assertLess(by_id["LIN-F01"]["timestamp"], by_id["LIN-A02"]["timestamp"])
        self.assertEqual(by_id["LIN-F01"]["action"], "deleted")
        self.assertIn("exit=0", by_id["LIN-F01"]["raw"])
        self.assertIn("UID 1000", linux["learning"]["documents"][0]["text"])
        for case in (windows, linux):
            self.assertEqual({e["id"] for e in case["events"]}, {i for s in case["stages"] for i in s["event_ids"]})
            self.assertTrue(all("answer" not in q and "explanation" not in q for q in case["learning"]["questions"]))

    def test_two_different_decisions_can_complete(self):
        for system in ("windows", "linux"):
            result = review_mission(submission(system))
            self.assertTrue(result["completed"])
            self.assertTrue(result["resolution"])
            self.assertEqual(len(result["skills"]), 4)

    def test_wrong_answers_or_missing_evidence_do_not_pass(self):
        payload = submission("windows")
        payload["answers"]["proof"] = "1"
        result = review_mission(payload)
        self.assertFalse(result["completed"])
        self.assertFalse(result["skills"][1]["passed"])
        self.assertIn("4660", result["feedback"][1]["text"])
        payload = submission("linux")
        payload["evidence_ids"] = ["LIN-A01"]
        self.assertFalse(review_mission(payload)["completed"])
        payload = submission("windows")
        payload["decision"] = "investigate"
        self.assertFalse(review_mission(payload)["completed"])

    def test_early_review_and_invalid_inputs(self):
        payload = submission("windows")
        payload["document_ids"] = []
        self.assertEqual(review_mission(payload)["resolution"], "")
        for field, value in [("evidence_ids", ["WIN-99"]), ("document_ids", ["DOC-99"]), ("answers", {"proof": "99"}), ("answers", {"proof": []}), ("answers", []), ("rationale", 12)]:
            invalid = submission("windows")
            invalid[field] = value
            with self.assertRaises(ValueError):
                review_mission(invalid)

    def test_negated_deletion_is_not_flagged_as_an_assertion(self):
        payload = {"mission_id": "windows-open", "decision": "investigate", "evidence_ids": ["WIN-04"], "rationale": "WIN-04 indica un derecho; no hay borrado confirmado."}
        result = review_mission(payload)
        self.assertNotIn("Un 4663 con derecho DELETE no confirma una eliminación.", " ".join(f["text"] for f in result["feedback"]))
        payload["rationale"] = "WIN-04 demuestra un borrado confirmado."
        self.assertIn("Un 4663 con derecho DELETE no confirma una eliminación.", " ".join(f["text"] for f in review_mission(payload)["feedback"]))
