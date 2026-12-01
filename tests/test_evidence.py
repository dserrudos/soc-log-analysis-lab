import unittest

from soc_evidence_lab.evidence import review_conclusion


class EvidenceReviewTest(unittest.TestCase):
    def test_keeps_evidence_and_inference_separate(self) -> None:
        review = review_conclusion("Veo fallos y quizá fuerza bruta", ["LNX-001"])
        self.assertEqual(review[0].category, "evidence")
        self.assertEqual(review[1].category, "inference")
        self.assertIn("LNX-001", review[0].event_ids)

    def test_flags_a_claim_of_compromise_as_unsupported(self) -> None:
        review = review_conclusion("El atacante comprometió el servidor", ["LNX-007"])
        self.assertTrue(any(item.category == "unsupported" and not item.event_ids for item in review))

    def test_user_answer_gets_specific_feedback(self) -> None:
        answer = (
            "ana no se acordaba de la contraseña intento varias veces y finalmente "
            "coloco la contraseña correcta. es un acceso normal. por los minutos. "
            "si fuera un ataque seria mas rapido los fallidos"
        )
        review = review_conclusion(answer, ["LNX-001", "LNX-007"])
        titles = {item.title for item in review}
        self.assertIn("Tu explicación es posible", titles)
        self.assertIn("No podemos confirmar que fue un acceso normal", titles)
        self.assertIn("El tiempo no descarta un ataque", titles)
        self.assertFalse(any(item.title == "Señala tus fuentes" for item in review))

    def test_asks_for_missing_event_citation(self) -> None:
        review = review_conclusion("Después hubo un acceso correcto", ["LNX-001"])
        self.assertTrue(any(item.title == "Falta la prueba del acceso" for item in review))
