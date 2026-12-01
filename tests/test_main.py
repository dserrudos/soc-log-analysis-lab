import json
import io
import os
import threading
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from pathlib import Path

from soc_evidence_lab.main import main, make_server


class MainTest(unittest.TestCase):
    def test_main_runs(self) -> None:
        self.assertIsNone(main([]))

    def test_server_is_bound_to_localhost(self) -> None:
        server = make_server(0)
        try:
            self.assertEqual(server.server_address[0], "127.0.0.1")
        finally:
            server.server_close()

    def test_case_and_review_are_served_together(self) -> None:
        server = make_server(0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_port}"
        try:
            with urlopen(f"{base}/case.json") as response:
                case = json.load(response)
            self.assertEqual(len(case["events"]), 8)
            request = Request(
                f"{base}/api/review",
                data=json.dumps({
                    "conclusion": "Ana olvidó la contraseña y fue un acceso normal por los minutos.",
                    "selected_ids": ["LNX-006"],
                }).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urlopen(request) as response:
                feedback = json.load(response)["feedback"]
            titles = {item["title"] for item in feedback}
            self.assertIn("Tu explicación es posible", titles)
            self.assertIn("No podemos confirmar que fue un acceso normal", titles)
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def test_file_activity_import_through_http(self) -> None:
        server = make_server(0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_port}"
        sample = Path(__file__).resolve().parents[1] / "src" / "soc_evidence_lab" / "web" / "sample-file-audit.log"
        try:
            with urlopen(f"{base}/files.html") as response:
                page = response.read()
                self.assertEqual(response.headers.get("Cache-Control"), "no-store")
                self.assertIn(b"Windows y Linux", page)
                self.assertNotIn(b"OPCI\xc3\x93N C", page)
                self.assertIn(b"source-guide.html", page)
            with urlopen(f"{base}/source-guide.html") as response:
                guide = response.read()
                self.assertIn(b"wevtutil epl Security", guide)
                self.assertIn(b"ausearch -k soc_files", guide)
            request = Request(
                f"{base}/api/files/import",
                data=json.dumps({"content": sample.read_text(encoding="utf-8")}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urlopen(request) as response:
                result = json.load(response)
            self.assertEqual([item["action"] for item in result["events"]], ["created", "modified", "deleted", "renamed"])
            self.assertEqual(len(result["skipped"]), 2)
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def test_unified_import_accepts_linux_and_windows(self) -> None:
        server = make_server(0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_port}"
        web = Path(__file__).resolve().parents[1] / "src" / "soc_evidence_lab" / "web"
        try:
            for name, payload, expected in [
                ("auditd", {"format": "linux-auditd", "content": (web / "sample-file-audit.log").read_text(encoding="utf-8")}, 4),
                ("auth", {"format": "linux-auth", "content": (web / "sample-auth.log").read_text(encoding="utf-8"), "year": 2026, "timezone": "Europe/Madrid"}, 4),
                ("windows", {"format": "windows-xml", "content": (web / "sample-windows.xml").read_text(encoding="utf-8")}, 6),
            ]:
                with self.subTest(name=name):
                    request = Request(f"{base}/api/import", data=json.dumps(payload).encode("utf-8"), headers={"Content-Type": "application/json"}, method="POST")
                    with urlopen(request) as response:
                        result = json.load(response)
                    self.assertEqual(len(result["events"]), expected)
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def test_synthetic_scenarios_are_created_and_parsed_locally(self) -> None:
        server = make_server(0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_port}"
        try:
            with urlopen(f"{base}/api/scenarios") as response:
                catalog = json.load(response)["scenarios"]
            self.assertEqual({item["id"] for item in catalog}, {"linux-auth", "linux-auth-failures", "linux-files", "linux-files-open", "windows-files", "windows-right-only"})
            for scenario_id, platform, expected_actions in [
                ("linux-auth", "Linux", None),
                ("linux-auth-failures", "Linux", "failures-only"),
                ("linux-files", "Linux", ["created", "modified", "deleted"]),
                ("linux-files-open", "Linux", ["created", "modified"]),
                ("windows-files", "Windows", ["auth_failure", "auth_failure", "auth_success", "deleted", "write_access"]),
                ("windows-right-only", "Windows", ["auth_failure", "auth_failure", "auth_success", "delete_access", "write_access"]),
            ]:
                request = Request(f"{base}/api/scenarios/generate", data=json.dumps({"scenario_id": scenario_id}).encode(), headers={"Content-Type": "application/json"}, method="POST")
                with urlopen(request) as response:
                    result = json.load(response)
                self.assertTrue(result["synthetic"])
                self.assertEqual({event["platform"] for event in result["events"]}, {platform})
                actions = [event["action"] for event in result["events"]]
                if expected_actions is None:
                    self.assertIn(len(actions), {5, 6, 7})
                    self.assertEqual(actions[:-1], ["auth_failure"] * (len(actions) - 1))
                    self.assertEqual(actions[-1], "auth_success")
                elif expected_actions == "failures-only":
                    self.assertIn(len(actions), {4, 5, 6})
                    self.assertEqual(actions, ["auth_failure"] * len(actions))
                else:
                    self.assertEqual(actions, expected_actions)
                self.assertIn("answer", result["scenario"])
            invalid = Request(f"{base}/api/scenarios/generate", data=b'{"scenario_id":"arbitrary"}', headers={"Content-Type": "application/json"}, method="POST")
            with self.assertRaises(HTTPError):
                urlopen(invalid)
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def test_mission_page_and_review_endpoint(self) -> None:
        server = make_server(0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_port}"
        try:
            with urlopen(f"{base}/mission.html") as response:
                self.assertIn(b"Empezar misi", response.read())
            with urlopen(f"{base}/api/missions") as response:
                self.assertEqual(len(json.load(response)["missions"]), 6)
            start = Request(f"{base}/api/missions/start", data=b'{"mission_id":"windows"}', headers={"Content-Type": "application/json"}, method="POST")
            with urlopen(start) as response:
                mission = json.load(response)
            self.assertEqual(len(mission["stages"]), 3)
            review = Request(f"{base}/api/missions/review", data=json.dumps({"mission_id": "windows", "decision": "escalate", "evidence_ids": ["WIN-04"], "rationale": "Escalaría para validar el borrado del archivo con el responsable.", "hypothesis": "Puede ser una tarea legítima."}).encode(), headers={"Content-Type": "application/json"}, method="POST")
            with urlopen(review) as response:
                result = json.load(response)
            self.assertTrue(result["feedback"])
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def test_ai_api_status_and_analysis_endpoint(self) -> None:
        server = make_server(0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_port}"
        event = {"id": "F1-LNX-L1", "timestamp": 1, "platform": "Linux", "source": "auth.log", "category": "auth", "action": "auth_failure", "actor": "ana", "ip": "203.0.113.1", "path": "/tmp/a", "raw": "do-not-send"}
        fake = io.BytesIO(json.dumps({"choices": [{"message": {"content": "Evento F1-LNX-L1: fallo."}}], "model": "mock/model"}).encode())
        try:
            with patch.dict(os.environ, {"OPENROUTER_API_KEY": "unit-secret", "AI_MODEL": "mock/model"}), patch("soc_evidence_lab.assistant.urlopen", return_value=fake):
                with urlopen(f"{base}/api/ai/status") as response:
                    status = json.load(response)
                self.assertTrue(status["configured"])
                self.assertNotIn("key", status)
                request = Request(f"{base}/api/ai/analyze", data=json.dumps({"events": [event], "anonymize": True}).encode(), headers={"Content-Type": "application/json"}, method="POST")
                with urlopen(request) as response:
                    result = json.load(response)
            self.assertEqual(result["model"], "mock/model")
            self.assertEqual(result["event_ids"], ["F1-LNX-L1"])
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


if __name__ == "__main__":
    unittest.main()
