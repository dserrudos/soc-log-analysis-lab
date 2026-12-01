"""Revisión didáctica y verificable del caso SSH incluido.

Este módulo usa reglas explícitas, no un modelo de IA. Su propósito es devolver
comentarios sobre las afirmaciones del alumno sin fingir que conoce su intención
ni la identidad de la persona detrás de una cuenta.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import asdict, dataclass


FAILURES = ("LNX-001", "LNX-002", "LNX-003", "LNX-004", "LNX-005", "LNX-006")
SUCCESS = "LNX-007"
ALL_IDS = set((*FAILURES, SUCCESS, "LNX-008"))


@dataclass(frozen=True)
class Feedback:
    category: str
    title: str
    explanation: str
    event_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _plain(value: str) -> str:
    value = unicodedata.normalize("NFKD", value.lower())
    return "".join(char for char in value if not unicodedata.combining(char))


def review_conclusion(conclusion: str, selected_ids: list[str] | None = None) -> list[Feedback]:
    """Revisa lo escrito y las fuentes elegidas por el alumno.

Las reglas son deliberadamente estrechas: si una idea no se reconoce, se invita
    al alumno a reformularla en vez de simular una comprensión general del texto.
    """
    text = _plain(conclusion)
    chosen = set(selected_ids or []) & ALL_IDS
    feedback: list[Feedback] = []

    if re.search(r"(fall|rechaz|intento|contrasena|clave)", text):
        feedback.append(Feedback(
            "evidence", "Intentos fallidos bien observados",
            "Hay seis contraseñas rechazadas para la cuenta ana desde 203.0.113.44 entre las 10:02:14 y las 10:05:48.",
            FAILURES,
        ))
    if re.search(r"(acceso|entr|correct|acept|consigui|inicio sesion)", text):
        feedback.append(Feedback(
            "evidence", "Acceso posterior confirmado",
            "El evento LNX-007 confirma que se aceptó una contraseña de la cuenta ana desde esa misma IP. No registra quién estaba al teclado.",
            (SUCCESS,),
        ))
    if re.search(r"(olvid|record|acord|equivoc|error de usuario)", text):
        feedback.append(Feedback(
            "inference", "Tu explicación es posible",
            "Que la persona olvidara la contraseña encaja con los eventos, pero los registros no muestran su memoria ni su intención. Mantenlo como hipótesis.",
            (*FAILURES, SUCCESS),
        ))
    if re.search(r"(normal|legitim|segur[oa]|no (es|fue|hay) (un )?ataque)", text):
        feedback.append(Feedback(
            "unsupported", "No podemos confirmar que fue un acceso normal",
            "Los registros prueban autenticaciones, no que la persona estuviera autorizada ni que el acceso fuera inocuo. Un acceso correcto también puede ocurrir tras obtener una contraseña ajena.",
            (SUCCESS,),
        ))
    if re.search(r"(minut|rapido|lento|velocidad|segund|frecuencia)", text):
        feedback.append(Feedback(
            "correction", "El tiempo no descarta un ataque",
            "Los seis fallos abarcan 3 min 34 s. Una persona puede equivocarse rápido y un ataque puede espaciar intentos. La velocidad por sí sola no distingue ambos casos.",
            FAILURES,
        ))
    if re.search(r"(ataque|fuerza bruta|brute force|sospech|malicios)", text):
        feedback.append(Feedback(
            "inference", "Un ataque también es una hipótesis",
            "El patrón es compatible con intentos automatizados o manuales. Estos eventos no permiten atribuir intención ni confirmar que el servidor fue comprometido.",
            (*FAILURES, SUCCESS),
        ))
    if re.search(r"(compromet|robo|malware|intrusi|hackeo|atacante)", text):
        feedback.append(Feedback(
            "unsupported", "La intrusión no está demostrada",
            "Aquí no hay comandos ejecutados, cambios de archivos ni conexiones posteriores suficientes para afirmar un compromiso.",
        ))

    if not feedback:
        feedback.append(Feedback(
            "question", "Todavía no puedo revisar esa afirmación",
            "Este tutor inicial reconoce observaciones sobre intentos fallidos, acceso correcto, ritmo e hipótesis de acceso normal o ataque. Describe una de ellas con tus palabras.",
        ))

    if not chosen:
        feedback.append(Feedback(
            "question", "Señala tus fuentes",
            "Selecciona en la línea temporal los eventos que usaste. Una conclusión SOC debe poder volver a sus registros.",
        ))
    else:
        if re.search(r"(fall|rechaz|intento|contrasena|clave)", text) and not chosen.intersection(FAILURES):
            feedback.append(Feedback(
                "question", "Falta la prueba de los fallos",
                "Has mencionado intentos fallidos, pero no seleccionaste ninguno de los eventos LNX-001 a LNX-006.",
                FAILURES,
            ))
        if re.search(r"(acceso|entr|correct|acept|consigui|inicio sesion)", text) and SUCCESS not in chosen:
            feedback.append(Feedback(
                "question", "Falta la prueba del acceso",
                "Has mencionado un acceso correcto. Selecciona LNX-007 para respaldarlo.",
                (SUCCESS,),
            ))

    feedback.append(Feedback(
        "next", "Tu siguiente comprobación",
        "¿La IP era habitual para esa cuenta? ¿Qué hizo la sesión después? Sin ese contexto, deja abiertas las hipótesis de error legítimo y acceso no autorizado.",
    ))
    return feedback
