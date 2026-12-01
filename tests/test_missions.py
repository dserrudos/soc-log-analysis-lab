import unittest

from soc_evidence_lab.missions import build_mission, list_missions, review_mission


class MissionTest(unittest.TestCase):
    def test_four_missions_have_progressive_sources_and_coherent_timeline(self):
        self.assertEqual({item["id"] for item in list_missions()}, {"windows-workshop", "linux-workshop", "windows", "windows-open", "linux", "linux-open"})
        for mission_id in ("windows", "windows-open", "linux", "linux-open"):
            with self.subTest(mission_id=mission_id):
                data = build_mission(mission_id)
                self.assertTrue(data["synthetic"])
                self.assertEqual(len(data["stages"]), 3)
                ids = [event["id"] for event in data["events"]]
                self.assertEqual(len(ids), len(set(ids)))
                self.assertEqual(set(ids), set().union(*(set(stage["event_ids"]) for stage in data["stages"])))
                self.assertTrue(all(event["raw"] for event in data["events"]))
        windows = build_mission("windows")
        deletion = next(event for event in windows["events"] if event["action"] == "deleted")
        self.assertIn("4660", deletion["raw"])
        self.assertNotIn(deletion["id"], windows["stages"][0]["event_ids"])
        linux = build_mission("linux")
        success = next(event for event in linux["events"] if event["action"] == "auth_success")
        deletion = next(event for event in linux["events"] if event["action"] == "deleted")
        self.assertLess(deletion["timestamp"], success["timestamp"])
        windows_open = build_mission("windows-open")
        self.assertEqual([event["action"] for event in windows_open["events"]], ["auth_failure", "auth_failure", "auth_success", "delete_access", "write_access"])
        self.assertNotIn("4660", " ".join(event["raw"] for event in windows_open["events"]))
        linux_open = build_mission("linux-open")
        self.assertNotIn("auth_success", [event["action"] for event in linux_open["events"]])
        self.assertEqual([event["action"] for event in linux_open["events"] if event["category"] == "file"], ["created", "modified"])

    def test_review_responds_to_selected_evidence_and_decision(self):
        result = review_mission({"mission_id": "windows", "decision": "escalate", "evidence_ids": ["WIN-03", "WIN-04", "WIN-05"], "rationale": "WIN-03 registra el acceso y WIN-04 confirma el borrado. Escalaría para validar la cuenta.", "hypothesis": "Puede ser una tarea autorizada.", "unknowns": "Falta comprobar el ticket de cambio."})
        feedback = " ".join(item["text"] for item in result["feedback"])
        self.assertIn("WIN-04", feedback)
        self.assertIn("WIN-05", feedback)
        self.assertIn("Escalar", feedback)
        overclaim = review_mission({"mission_id": "windows", "decision": "close", "evidence_ids": ["WIN-05"], "rationale": "WIN-04 demuestra que fue el atacante y WIN-05 modificó el documento.", "hypothesis": "Fue un atacante.", "unknowns": "Falta comprobar el ticket."})
        advice = " ".join(item["text"] for item in overclaim["feedback"])
        self.assertIn("no los marcaste", advice)
        self.assertIn("no identifican", advice)
        self.assertIn("cambio de contenido", advice)
        with self.assertRaises(ValueError):
            review_mission({"mission_id": "windows", "decision": "close", "evidence_ids": ["LIN-F03"], "rationale": "", "hypothesis": ""})

    def test_early_review_teaches_evidence_limits_without_revealing_hidden_event(self):
        result = review_mission({"mission_id": "windows", "decision": "escalate", "evidence_ids": ["WIN-01", "WIN-03"], "rationale": "WIN-01 y WIN-03 muestran un rechazo y un acceso, pero no prueban el borrado.", "hypothesis": "Una sola persona usó la cuenta.", "unknowns": "Hablar con el titular y consultar la auditoría de archivos."})
        feedback = " ".join(item["text"] for item in result["feedback"])
        self.assertIn("no prueban un borrado", feedback)
        self.assertIn("no sostienen que el archivo se borrara", feedback)
        self.assertIn("cuántas personas", feedback)
        self.assertNotIn("WIN-04", feedback)
        linux = review_mission({"mission_id": "linux", "decision": "investigate", "evidence_ids": ["LIN-A01"], "rationale": "LIN-A01 muestra un acceso que requiere correlación con otra fuente.", "hypothesis": "Podría ser autorizado.", "unknowns": "Falta la actividad de archivos."})
        self.assertNotIn("LIN-F03", " ".join(item["text"] for item in linux["feedback"]))

    def test_new_outcomes_reward_careful_claims_and_reject_unproved_deletions(self):
        windows = review_mission({"mission_id": "windows-open", "decision": "investigate", "evidence_ids": ["WIN-03", "WIN-04"], "rationale": "WIN-04 registra DELETE, pero no hay borrado confirmado; revisaré el aviso.", "hypothesis": "Podría ser una operación distinta del borrado.", "unknowns": "Buscar 4660 correlacionado y validar la cobertura."})
        advice = " ".join(item["text"] for item in windows["feedback"])
        self.assertIn("no hay borrado confirmado", advice)
        self.assertIn("Seguir investigando", advice)
        overclaim = review_mission({"mission_id": "windows-open", "decision": "close", "evidence_ids": ["WIN-04"], "rationale": "WIN-04 prueba un borrado confirmado del archivo.", "hypothesis": "El archivo fue borrado.", "unknowns": "No consta otra fuente."})
        self.assertIn("no confirma una eliminación", " ".join(item["text"] for item in overclaim["feedback"]))
        linux = review_mission({"mission_id": "linux-open", "decision": "investigate", "evidence_ids": ["LIN-A01", "LIN-F01", "LIN-F02"], "rationale": "LIN-A01 muestra un rechazo; LIN-F01 y LIN-F02 muestran creación y modificación.", "hypothesis": "El aviso mezcla hechos que aún no están vinculados.", "unknowns": "Comprobar el intervalo y la cobertura de auditoría."})
        advice = " ".join(item["text"] for item in linux["feedback"])
        self.assertIn("no muestran una sesión aceptada", advice)
        self.assertIn("No contienen una eliminación confirmada", advice)
        with self.assertRaises(ValueError):
            review_mission({"mission_id": "linux-open", "decision": "investigate", "evidence_ids": ["LIN-F03"], "rationale": "", "hypothesis": "", "unknowns": ""})


if __name__ == "__main__":
    unittest.main()
