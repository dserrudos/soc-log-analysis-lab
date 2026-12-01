"""Misiones locales de investigación y revisión explicable de decisiones."""

from __future__ import annotations

import re
import unicodedata

from soc_evidence_lab.scenarios import generate_scenario
from soc_evidence_lab.workshops import CATALOG as WORKSHOPS, build_workshop, review_workshop


CATALOG = [
    {"id": "windows", "title": "Turno de mañana · Windows", "system": "Windows", "duration": "15–20 min", "summary": "Una cuenta accede tras dos rechazos y llega una alerta sobre documentos."},
    {"id": "windows-open", "title": "Derecho DELETE · Windows", "system": "Windows", "duration": "15–20 min", "summary": "Aparece un derecho DELETE, pero falta la confirmación del borrado."},
    {"id": "linux", "title": "Turno de tarde · Linux", "system": "Linux", "duration": "15–20 min", "summary": "Un acceso SSH y actividad en una carpeta aparecen en el mismo intervalo."},
    {"id": "linux-open", "title": "Aviso sin confirmación · Linux", "system": "Linux", "duration": "15–20 min", "summary": "Hay rechazos SSH y actividad de archivos, pero el aviso mezcla hechos no confirmados."},
]


def list_missions() -> list[dict[str, str]]:
    return [dict(item) for item in WORKSHOPS + CATALOG]


def build_mission(mission_id: object) -> dict[str, object]:
    if mission_id in [item["id"] for item in WORKSHOPS]:
        return build_workshop(mission_id)
    if mission_id == "windows":
        generated = generate_scenario("windows-files")
        events = [{**event, "id": f"WIN-{index:02d}", "synthetic": True} for index, event in enumerate(generated["events"], 1)]
        if [event["action"] for event in events] != ["auth_failure", "auth_failure", "auth_success", "deleted", "write_access"]:
            raise ValueError("El caso Windows no superó la validación de sus eventos.")
        stages = [
            {"title": "Alerta inicial", "source": "Security · accesos", "prompt": "Revisa los intentos y el acceso aceptado.", "event_ids": ["WIN-01", "WIN-02", "WIN-03"]},
            {"title": "Consultar actividad de documentos", "source": "Security · acceso a objetos", "prompt": "¿Un derecho de escritura demuestra que cambió el contenido?", "event_ids": ["WIN-05"]},
            {"title": "Correlacionar el posible borrado", "source": "Security · eventos 4663 y 4660", "prompt": "Comprueba si hay confirmación del borrado y qué ruta afecta.", "event_ids": ["WIN-04"]},
        ]
        context = "Eres el analista SOC junior de una empresa de digitalización. Un responsable informa de que un documento no aparece. La cuenta implicada ha iniciado sesión después de varios rechazos. Necesita una decisión razonada antes de actuar."
        task = "Determina qué pasó según los registros, qué sigue sin saberse y si procede escalar el caso."
        hints = ["Empieza por el orden temporal: separa intentos fallidos, acceso correcto y actividad de archivos.", "Busca la pareja 4663 + 4660. Un 4663 con derecho de escritura no confirma una modificación."]
    elif mission_id == "windows-open":
        generated = generate_scenario("windows-right-only")
        events = [{**event, "id": f"WIN-{index:02d}", "synthetic": True} for index, event in enumerate(generated["events"], 1)]
        if [event["action"] for event in events] != ["auth_failure", "auth_failure", "auth_success", "delete_access", "write_access"]:
            raise ValueError("El caso Windows sin confirmación no superó la validación de sus eventos.")
        stages = [
            {"title": "Alerta inicial", "source": "Security · accesos", "prompt": "Ordena los intentos y el acceso aceptado.", "event_ids": ["WIN-01", "WIN-02", "WIN-03"]},
            {"title": "Consultar operaciones de documentos", "source": "Security · acceso a objetos", "prompt": "¿Qué operación registra esta fuente?", "event_ids": ["WIN-05"]},
            {"title": "Comprobar el derecho de eliminación", "source": "Security · evento 4663", "prompt": "¿Este evento confirma que el archivo desapareció?", "event_ids": ["WIN-04"]},
        ]
        context = "Un aviso automático relaciona una cuenta que accedió tras dos rechazos con un documento que un compañero no encuentra. La exportación de Seguridad contiene un acceso con derecho DELETE, pero tu responsable necesita saber si hay un borrado probado."
        task = "Separa lo observado de lo supuesto, decide el siguiente paso e indica qué registro pedirías para confirmar o descartar el borrado."
        hints = ["Que una cuenta se autentique no vincula por sí solo ese acceso con una operación posterior.", "Busca si el derecho DELETE tiene un evento de eliminación correlacionado; comprueba también la cobertura de auditoría."]
    elif mission_id == "linux":
        auth = generate_scenario("linux-auth")["events"]
        files = generate_scenario("linux-files")["events"]
        auth_events = [{**event, "id": f"LIN-A{index:02d}", "synthetic": True} for index, event in enumerate(auth, 1)]
        file_events = [{**event, "id": f"LIN-F{index:02d}", "synthetic": True} for index, event in enumerate(files, 1)]
        if [event["action"] for event in file_events] != ["created", "modified", "deleted"]:
            raise ValueError("El caso Linux no superó la validación de sus eventos.")
        events = auth_events + file_events
        stages = [
            {"title": "Alerta inicial", "source": "sshd · autenticación", "prompt": "¿Qué indica la secuencia de rechazos y éxito?", "event_ids": [event["id"] for event in auth_events]},
            {"title": "Consultar carpeta vigilada", "source": "auditd · creación y cambio", "prompt": "Identifica qué operaciones quedaron registradas como exitosas.", "event_ids": ["LIN-F01", "LIN-F02"]},
            {"title": "Comprobar el borrado", "source": "auditd · eliminación", "prompt": "Compara la hora del borrado con la del acceso SSH aceptado.", "event_ids": ["LIN-F03"]},
        ]
        context = "Eres el analista SOC junior de una empresa de digitalización. Un aviso relaciona varios intentos SSH con cambios en una carpeta de trabajo. Tu responsable quiere saber si esa relación se sostiene en los horarios de los registros."
        task = "Reconstruye los hechos y decide si hace falta investigar más, cerrar o escalar. Evita atribuir una acción de archivo al acceso SSH sin comprobar el orden temporal."
        hints = ["Compara las horas de cada acción; que dos eventos estén cerca no demuestra que uno causara el otro.", "La creación, modificación y eliminación aparecen antes del acceso SSH correcto. ¿Qué hipótesis descarta ese orden?"]
    elif mission_id == "linux-open":
        auth = generate_scenario("linux-auth-failures")["events"]
        files = generate_scenario("linux-files-open")["events"]
        auth_events = [{**event, "id": f"LIN-A{index:02d}", "synthetic": True} for index, event in enumerate(auth, 1)]
        file_events = [{**event, "id": f"LIN-F{index:02d}", "synthetic": True} for index, event in enumerate(files, 1)]
        if not auth_events or any(event["action"] != "auth_failure" for event in auth_events) or [event["action"] for event in file_events] != ["created", "modified"]:
            raise ValueError("El caso Linux sin confirmación no superó la validación de sus eventos.")
        events = auth_events + file_events
        stages = [
            {"title": "Alerta inicial", "source": "sshd · autenticación", "prompt": "¿Se aceptó alguno de los intentos de este intervalo?", "event_ids": [event["id"] for event in auth_events]},
            {"title": "Consultar carpeta vigilada", "source": "auditd · primera operación", "prompt": "Identifica el hecho registrado, sin asumir todavía qué pasó después.", "event_ids": ["LIN-F01"]},
            {"title": "Completar la cronología", "source": "auditd · operación posterior", "prompt": "¿Qué confirma la segunda operación y qué parte del aviso falta probar?", "event_ids": ["LIN-F02"]},
        ]
        context = "Llegan varios rechazos SSH y un compañero afirma que desapareció un documento de una carpeta vigilada. Tu responsable te pide comprobar si los registros de este intervalo respaldan una entrada y una eliminación."
        task = "Contrasta el aviso con SSH y auditd. Indica qué operaciones constan, qué no aparece en la exportación y qué dato pedirías antes de cerrar o escalar."
        hints = ["Distingue un intento rechazado de una sesión aceptada.", "Una exportación sin evento de borrado no demuestra que nunca ocurrió; revisa intervalo y cobertura de auditd."]
    else:
        raise ValueError("Elige una misión disponible.")
    meta = next(item for item in CATALOG if item["id"] == mission_id)
    return {"mission": {**meta, "context": context, "task": task, "hints": hints}, "stages": stages, "events": events, "synthetic": True}


def review_mission(payload: object) -> dict[str, object]:
    if not isinstance(payload, dict):
        raise ValueError("La revisión necesita una decisión y sus evidencias.")
    mission_id = payload.get("mission_id")
    if mission_id in [item["id"] for item in WORKSHOPS]:
        return review_workshop(payload)
    if mission_id not in {"windows", "windows-open", "linux", "linux-open"}:
        raise ValueError("Misión no reconocida.")
    decision = payload.get("decision")
    if decision not in {"close", "investigate", "escalate"}:
        raise ValueError("Selecciona cerrar, investigar o escalar.")
    evidence = payload.get("evidence_ids", [])
    if not isinstance(evidence, list) or len(evidence) > 20 or not all(isinstance(item, str) for item in evidence):
        raise ValueError("Selecciona hasta 20 identificadores de evidencia válidos.")
    if mission_id.startswith("windows"):
        allowed = {"WIN-01", "WIN-02", "WIN-03", "WIN-04", "WIN-05"}
    else:
        allowed = {f"LIN-A{index:02d}" for index in range(1, 8)} | ({"LIN-F01", "LIN-F02"} if mission_id == "linux-open" else {"LIN-F01", "LIN-F02", "LIN-F03"})
    if not set(evidence) <= allowed:
        raise ValueError("Hay evidencias que no pertenecen a esta misión.")
    rationale = payload.get("rationale", "")
    hypothesis = payload.get("hypothesis", "")
    unknowns = payload.get("unknowns", "")
    if not all(isinstance(value, str) for value in (rationale, hypothesis, unknowns)) or len(rationale) > 4000 or len(hypothesis) > 2000 or len(unknowns) > 2000:
        raise ValueError("Las notas de la misión tienen un formato o tamaño no válido.")
    selected = set(evidence)
    feedback = []
    if len(rationale.strip()) < 30:
        feedback.append({"kind": "improve", "text": "Explica tu decisión en una o dos frases: hecho observado, evidencia y qué falta confirmar."})
    else:
        feedback.append({"kind": "good", "text": "Has escrito una justificación revisable. Contrasta cada afirmación con los eventos citados."})
    if not hypothesis.strip():
        feedback.append({"kind": "improve", "text": "Anota al menos una hipótesis alternativa antes de cerrar la investigación."})
    if not unknowns.strip():
        feedback.append({"kind": "improve", "text": "Anota qué dato pedirías para confirmar o descartar tu hipótesis."})
    if not selected:
        feedback.append({"kind": "improve", "text": "Marca al menos un evento como evidencia para que tu decisión sea comprobable."})
    cited = set(re.findall(r"\b(?:WIN-0[1-5]|LIN-[AF]\d{2})\b", rationale.upper()))
    missing_citations = sorted(cited - selected)
    if missing_citations:
        feedback.append({"kind": "improve", "text": f"Mencionas {', '.join(missing_citations)} en la justificación, pero no los marcaste como evidencia."})
    if selected and not cited:
        feedback.append({"kind": "improve", "text": "Incluye en tu justificación los ID de los eventos seleccionados para que otro analista pueda seguirla."})
    plain = "".join(char for char in unicodedata.normalize("NFKD", rationale.lower()) if not unicodedata.combining(char))
    all_notes = "".join(char for char in unicodedata.normalize("NFKD", " ".join((rationale, hypothesis, unknowns)).lower()) if not unicodedata.combining(char))
    if re.search(r"(ataque confirmado|intrusion confirmada|culpable|fue el atacante|se sabe quien|una sola persona|la misma persona)", all_notes):
        feedback.append({"kind": "caution", "text": "Los registros identifican cuentas y operaciones; no identifican por sí solos a las personas que actuaron ni prueban cuántas personas fueron."})
    if mission_id == "windows":
        if "WIN-04" in selected:
            feedback.append({"kind": "good", "text": "WIN-04 contiene 4663 y 4660 correlacionados: respalda un borrado de la ruta indicada."})
        else:
            feedback.append({"kind": "improve", "text": "Los eventos que citas no prueban un borrado. Consulta la fuente de actividad de archivos y distingue un derecho DELETE de un borrado confirmado antes de concluir."})
        if "WIN-05" in selected:
            feedback.append({"kind": "caution", "text": "WIN-05 prueba uso de un derecho de escritura. No demuestra por sí mismo un cambio de contenido."})
        if re.search(r"(modifico|edito|cambio el contenido)", plain) and "WIN-05" in selected:
            feedback.append({"kind": "caution", "text": "Si atribuyes una modificación a WIN-05, busca otra fuente que confirme el cambio de contenido."})
        if decision == "escalate":
            feedback.append({"kind": "good" if "WIN-04" in selected else "caution", "text": "Escalar para validar el borrado y el contexto de la cuenta es una decisión prudente. No afirmes todavía quién la utilizó." if "WIN-04" in selected else "Puedes escalar por precaución, pero las evidencias citadas todavía no sostienen que el archivo se borrara."})
        elif decision == "close":
            feedback.append({"kind": "improve", "text": "Antes de cerrar, revisa la actividad de archivos y explica qué dato permitiría descartar el aviso como incidente."})
        else:
            feedback.append({"kind": "caution", "text": "Seguir investigando es razonable. Deja constancia de qué hallazgo te llevaría a escalar."})
    elif mission_id == "windows-open":
        if "WIN-04" in selected:
            feedback.append({"kind": "good", "text": "WIN-04 registra uso del derecho DELETE, pero esta exportación no contiene un 4660 correlacionado: no hay borrado confirmado aquí."})
        else:
            feedback.append({"kind": "improve", "text": "Consulta también la fuente de acceso a objetos. Los eventos citados no permiten evaluar el supuesto borrado."})
        if "WIN-05" in selected:
            feedback.append({"kind": "caution", "text": "WIN-05 registra un derecho de escritura sobre otro documento; no prueba un cambio de contenido ni el borrado del archivo avisado."})
        if _affirmed(r"(borrado confirmado|se borro el archivo|archivo fue borrado)", all_notes):
            feedback.append({"kind": "caution", "text": "Un 4663 con derecho DELETE no confirma una eliminación. Solicita un 4660 correlacionado u otra fuente y comprueba la cobertura de auditoría."})
        if decision == "investigate":
            feedback.append({"kind": "good" if "WIN-04" in selected else "caution", "text": "Seguir investigando encaja con el derecho DELETE sin confirmación. Comprueba si existe otro evento de eliminación y valida el aviso con el responsable." if "WIN-04" in selected else "Seguir investigando es prudente; cita la operación de archivo que motiva esa decisión."})
        elif decision == "escalate":
            feedback.append({"kind": "caution", "text": "Puedes escalar por impacto potencial, pero presenta el borrado como no confirmado en esta exportación."})
        else:
            feedback.append({"kind": "improve", "text": "Cerrar ahora dejaría sin comprobar el documento ausente y la cobertura de auditoría. Indica qué dato permitiría descartarlo."})
    elif mission_id == "linux":
        if "LIN-F03" in selected:
            feedback.append({"kind": "good", "text": "LIN-F03 registra un borrado exitoso. Su hora es anterior al acceso SSH aceptado de esta misión."})
        else:
            feedback.append({"kind": "improve", "text": "Las evidencias citadas no bastan para situar el borrado. Consulta la fuente de archivos y compara su hora con la del acceso SSH."})
        if any(item.startswith("LIN-A") for item in selected):
            feedback.append({"kind": "good", "text": "Has incluido registros SSH para contrastar la secuencia con la actividad de archivos."})
        else:
            feedback.append({"kind": "improve", "text": "Cita al menos un evento SSH junto con los eventos de archivos para sostener la cronología."})
        if re.search(r"(borr[oó] despues del acceso|acceso ssh causo el borrado|tras el acceso ssh borro)", plain):
            feedback.append({"kind": "caution", "text": "Revisa el orden temporal: el borrado registrado precede al acceso SSH correcto."})
        if decision == "investigate":
            feedback.append({"kind": "good" if "LIN-F03" in selected else "caution", "text": "Investigar más encaja con la cronología: el borrado previo no puede atribuirse al acceso SSH posterior con estos datos." if "LIN-F03" in selected else "Seguir investigando es razonable; cita también la evidencia de archivos antes de relacionarla con el acceso SSH."})
        elif decision == "escalate":
            feedback.append({"kind": "caution", "text": "Puedes escalar por precaución, pero explica qué evidencias sostienen la cronología y qué relación aún no puedes demostrar."})
        else:
            feedback.append({"kind": "improve", "text": "Cerrar ahora dejaría sin aclarar la relación entre el acceso SSH y la actividad de archivos. Propón una comprobación adicional."})
    else:
        auth_selected = any(item.startswith("LIN-A") for item in selected)
        files_selected = any(item.startswith("LIN-F") for item in selected)
        if auth_selected:
            feedback.append({"kind": "good", "text": "Los eventos SSH citados registran rechazos; no muestran una sesión aceptada en este intervalo. Eso no descarta accesos fuera de la exportación."})
        else:
            feedback.append({"kind": "improve", "text": "Cita al menos un evento SSH para comprobar si el supuesto acceso fue aceptado."})
        if files_selected:
            feedback.append({"kind": "good", "text": "Los eventos auditd citados muestran creación o modificación. No contienen una eliminación confirmada en este intervalo."})
        else:
            feedback.append({"kind": "improve", "text": "Consulta y cita la fuente auditd antes de concluir qué pasó con el documento."})
        if _affirmed(r"(borrado confirmado|se borro el archivo|archivo fue borrado|intrusion confirmada)", all_notes):
            feedback.append({"kind": "caution", "text": "Esta exportación no respalda una entrada SSH aceptada ni un borrado. Revisa cobertura, intervalo y otras fuentes antes de afirmarlos."})
        if decision == "investigate":
            feedback.append({"kind": "good" if auth_selected and files_selected else "caution", "text": "Seguir investigando es razonable: contrasta el aviso con la cobertura de SSH y auditd antes de cerrarlo." if auth_selected and files_selected else "Seguir investigando es prudente; cita ambas fuentes para justificarlo."})
        elif decision == "escalate":
            feedback.append({"kind": "caution", "text": "Si escalas por precaución, indica que los hechos disponibles aún no confirman la entrada ni el borrado avisados."})
        else:
            feedback.append({"kind": "improve", "text": "No cierres solo por ausencia de esos eventos: comprueba que el intervalo y la auditoría cubren el hecho denunciado."})
    return {"feedback": feedback, "method": "reglas explicables", "note": "La revisión comprueba la decisión y las evidencias elegidas; las afirmaciones libres deben contrastarse con los registros originales."}


def _affirmed(pattern: str, text: str) -> bool:
    """Evita advertencias sobre negaciones simples; no pretende comprender prosa."""
    for clause in re.split(r"[.;!?\n]|\bpero\b", text):
        for match in re.finditer(pattern, clause):
            prefix = clause[:match.start()]
            if not re.search(r"\b(no|sin|ni|tampoco)\b(?:\s+\w+){0,5}\s*$", prefix):
                return True
    return False
