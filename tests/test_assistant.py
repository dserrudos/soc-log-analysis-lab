import io
import json
import os
import unittest
from unittest.mock import patch

from soc_evidence_lab.assistant import analyze_events, review_mission_with_ai


EVENT = {
    "id": "F1-LNX-L1", "timestamp": 1, "utc": "2026-01-01T00:00:01+00:00",
    "platform": "Linux", "source": "auth.log", "category": "auth", "action": "auth_failure",
    "actor": "ana", "host": "laptop-ana", "ip": "203.0.113.7", "path": "/home/ana/secret.txt",
    "previous_path": "", "process": "sshd", "detail": "password failed", "raw": "SECRET RAW LINE",
}


class AssistantTest(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, {"OPENROUTER_API_KEY": "test-secret", "AI_MODEL": "vendor/model"}, clear=True)
        self.env.start()
        self.addCleanup(self.env.stop)

    def test_anonymizes_data_and_never_sends_raw_log_or_key_in_body(self):
        response = {"choices": [{"message": {"content": "Hecho: F1-LNX-L1 registra un fallo."}}], "model": "vendor/model"}
        captured = {}

        def fake_urlopen(request, timeout):
            captured["request"] = request
            captured["timeout"] = timeout
            return io.BytesIO(json.dumps(response).encode())

        with patch("soc_evidence_lab.assistant.urlopen", side_effect=fake_urlopen):
            result = analyze_events([EVENT], anonymize=True)
        body = json.loads(captured["request"].data)
        sent = body["messages"][1]["content"]
        self.assertNotIn("ana", sent)
        self.assertNotIn("203.0.113.7", sent)
        self.assertNotIn("secret.txt", sent)
        self.assertNotIn("SECRET RAW LINE", sent)
        self.assertNotIn("test-secret", sent)
        self.assertEqual(captured["request"].get_header("Authorization"), "Bearer test-secret")
        self.assertEqual(captured["timeout"], 45)
        self.assertEqual(result["event_ids"], ["F1-LNX-L1"])
        self.assertFalse(result["incomplete"])
        self.assertFalse(result["retried"])

    def test_retries_empty_completion_once_with_larger_budget(self):
        empty = {"choices": [{"finish_reason": "length", "message": {"content": ""}}]}
        complete = {"choices": [{"finish_reason": "stop", "message": {"content": "F1-LNX-L1: un fallo de acceso."}}]}
        responses = [io.BytesIO(json.dumps(item).encode()) for item in (empty, complete)]
        with patch("soc_evidence_lab.assistant.urlopen", side_effect=responses) as open_mock:
            result = analyze_events([EVENT])
        budgets = [json.loads(call.args[0].data)["max_completion_tokens"] for call in open_mock.call_args_list]
        self.assertEqual(budgets, [1800, 3200])
        self.assertTrue(result["retried"])
        self.assertFalse(result["incomplete"])
        self.assertIn("F1-LNX-L1", result["answer"])

    def test_marks_partial_completion_when_retry_is_empty(self):
        partial = {"choices": [{"finish_reason": "length", "message": {"content": "F1-LNX-L1 indica un fallo."}}]}
        empty = {"choices": [{"finish_reason": "length", "message": {"content": ""}}]}
        responses = [io.BytesIO(json.dumps(item).encode()) for item in (partial, empty)]
        with patch("soc_evidence_lab.assistant.urlopen", side_effect=responses) as open_mock:
            result = analyze_events([EVENT])
        self.assertEqual(open_mock.call_count, 2)
        self.assertTrue(result["incomplete"])
        self.assertEqual(result["answer"], "F1-LNX-L1 indica un fallo.")

    def test_can_disable_anonymization_explicitly(self):
        response = {"choices": [{"message": {"content": "Review."}}]}
        with patch("soc_evidence_lab.assistant.urlopen", return_value=io.BytesIO(json.dumps(response).encode())) as open_mock:
            analyze_events([EVENT], anonymize=False)
        body = json.loads(open_mock.call_args.args[0].data)
        sent = body["messages"][1]["content"]
        self.assertIn("ana", sent)
        self.assertIn("203.0.113.7", sent)
        self.assertNotIn("SECRET RAW LINE", sent)

    def test_requires_configuration_and_bounded_event_count(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(ValueError, "no está configurado"):
                analyze_events([EVENT])
        with self.assertRaisesRegex(ValueError, "entre 1 y 20"):
            analyze_events([])

    def test_sanitizes_provider_auth_error(self):
        from urllib.error import HTTPError

        error = HTTPError("https://provider.invalid", 401, "unauthorized", {}, io.BytesIO(b"secret"))
        with patch("soc_evidence_lab.assistant.urlopen", side_effect=error):
            with self.assertRaisesRegex(ValueError, "rechazó la clave") as caught:
                analyze_events([EVENT])
        self.assertNotIn("secret", str(caught.exception))

    def test_mission_ai_sends_only_selected_normalized_evidence_and_notes(self):
        response = {"choices": [{"message": {"content": "WIN-04 confirma el borrado. WIN-99 no figura en las pruebas."}}]}
        payload = {
            "mission_id": "windows", "decision": "escalate", "evidence_ids": ["WIN-04"],
            "hypothesis": "Puede ser un borrado no autorizado.", "unknowns": "Consultar el cambio aprobado.",
            "rationale": "WIN-04 muestra un borrado que debo comprobar.", "consent": True,
            "events": [{**EVENT, "id": "WIN-04"}],
        }
        with patch("soc_evidence_lab.assistant.urlopen", return_value=io.BytesIO(json.dumps(response).encode())) as open_mock:
            result = review_mission_with_ai(payload)
        body = json.loads(open_mock.call_args.args[0].data)
        sent = body["messages"][1]["content"]
        self.assertIn("WIN-04", sent)
        self.assertNotIn("WIN-03", sent)
        self.assertNotIn('"raw"', sent)
        self.assertNotIn("test-secret", sent)
        self.assertIn("[ACTOR_1]", sent)
        self.assertEqual(result["unknown_references"], ["WIN-99"])

    def test_mission_ai_requires_consent_and_rejects_foreign_ids(self):
        payload = {"mission_id": "linux", "decision": "investigate", "evidence_ids": ["LIN-F03"],
                   "rationale": "Revisar LIN-F03.", "hypothesis": "", "unknowns": ""}
        with self.assertRaisesRegex(ValueError, "Confirma el envío"):
            review_mission_with_ai(payload)
        payload["consent"] = True
        payload["evidence_ids"] = ["WIN-04"]
        payload["events"] = [{**EVENT, "id": "WIN-04"}]
        with self.assertRaisesRegex(ValueError, "no pertenecen"):
            review_mission_with_ai(payload)

    def test_workshop_ai_receives_context_only_after_documents_are_cited(self):
        from soc_evidence_lab.missions import build_mission
        case = build_mission("windows-workshop")
        payload = {"mission_id": "windows-workshop", "decision": "close", "evidence_ids": ["WIN-03"],
                   "events": [case["events"][-1]], "consent": True, "document_ids": []}
        for cited in ([], ["DOC-01", "DOC-02"]):
            payload["document_ids"] = cited
            with patch("soc_evidence_lab.assistant._request_chat", return_value={}) as chat:
                review_mission_with_ai(payload)
            prompt = json.loads(chat.call_args.args[1][1]["content"])
            context = prompt["verified_exercise_context"]
            self.assertEqual("autorización previa" in context, bool(cited))
            self.assertNotIn('"raw"', json.dumps(prompt))
            self.assertNotIn(r"C:\Lab\duplicado.pdf", context)


if __name__ == "__main__":
    unittest.main()
