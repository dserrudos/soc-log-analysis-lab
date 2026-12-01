"""Dos recorridos reproducibles con pruebas consultables y evaluación por campos."""

from datetime import datetime, timezone
from xml.etree import ElementTree as ET

from soc_evidence_lab.log_import import normalize_auditd, parse_linux_auth, parse_windows_xml


CATALOG = [
    {"id": "windows-workshop", "title": "Aprende · El documento desaparecido · Windows", "system": "Windows", "duration": "15–20 min", "summary": "Lee los campos, consulta las pruebas de negocio y resuelve el aviso."},
    {"id": "linux-workshop", "title": "Practica · La carpeta de entregas · Linux", "system": "Linux", "duration": "15–20 min", "summary": "Contrasta SSH, auditd y autorizaciones para tomar una decisión comprobable."},
]


def _windows_events():
    rows = [
        ("4625", "09:01:00", {"TargetUserName": "ana", "IpAddress": "192.0.2.10", "LogonType": "3"}),
        ("4624", "09:02:00", {"TargetUserName": "ana", "IpAddress": "192.0.2.10", "LogonType": "3"}),
        ("4663", "09:05:00", {"SubjectUserName": "ana", "ObjectName": r"C:\Lab\duplicado.pdf", "AccessMask": "0x10000", "HandleId": "0xabc", "ProcessId": "0x220", "ProcessName": r"C:\Windows\explorer.exe"}),
        ("4660", "09:05:01", {"SubjectUserName": "ana", "HandleId": "0xabc", "ProcessId": "0x220"}),
    ]
    root = ET.Element("Events")
    for index, (code, clock, fields) in enumerate(rows, 1):
        event = ET.SubElement(root, "Event")
        system = ET.SubElement(event, "System")
        ET.SubElement(system, "Provider", {"Name": "Microsoft-Windows-Security-Auditing"})
        ET.SubElement(system, "EventID").text = code
        ET.SubElement(system, "EventRecordID").text = str(800 + index)
        ET.SubElement(system, "Computer").text = "LAB-WIN-01"
        ET.SubElement(system, "TimeCreated", {"SystemTime": f"2026-09-26T{clock}Z"})
        data = ET.SubElement(event, "EventData")
        for key, value in fields.items():
            ET.SubElement(data, "Data", {"Name": key}).text = value
    events = parse_windows_xml(ET.tostring(root, encoding="unicode"))["events"]
    for index, event in enumerate(events, 1):
        event.update(id=f"WIN-{index:02d}", synthetic=True)
    return events


def _linux_events():
    raw = "\n".join([
        "Sep 26 09:01:00 lab-linux-01 sshd[7001]: Failed password for ana from 192.0.2.10 port 51001 ssh2",
        "Sep 26 09:10:00 lab-linux-01 sshd[7002]: Accepted password for ana from 192.0.2.10 port 51002 ssh2",
    ])
    events = parse_linux_auth(raw, year=2026, tz_name="UTC")["events"]
    for index, event in enumerate(events, 1):
        event.update(id=f"LIN-A{index:02d}", synthetic=True)
    stamp = int(datetime(2026, 9, 26, 9, 5, tzinfo=timezone.utc).timestamp())
    audit = (
        f'type=SYSCALL msg=audit({stamp}.000:901): arch=c000003e syscall=263 success=yes exit=0 auid=1000 uid=1000 ses=7 comm="rm" exe="/usr/bin/rm" key="soc_lab"\n'
        f'type=PATH msg=audit({stamp}.000:901): item=0 name="/srv/entregas/cliente.pdf" inode=12000 nametype=DELETE'
    )
    files = normalize_auditd(audit)["events"]
    for event in files:
        event.update(id="LIN-F01", host="lab-linux-01 (inventario DOC-01)", synthetic=True)
    return sorted(events + files, key=lambda event: event["timestamp"])


def _question(key, prompt, options, answer, explanation, stage, evidence):
    return dict(id=key, prompt=prompt, options=[{"id": str(i), "label": label} for i, label in enumerate(options)], answer=str(answer), explanation=explanation, stage=stage, evidence=evidence)


def _definition(mission_id):
    windows = mission_id == "windows-workshop"
    if mission_id not in {item["id"] for item in CATALOG}:
        raise ValueError("Recorrido no reconocido.")
    if windows:
        events = _windows_events()
        documents = [
            {"id": "DOC-01", "title": "Ticket CHG-204 · aprobación previa", "text": r"Aprobado por la responsable de documentos el 25/09/2026. Eliminar C:\Lab\duplicado.pdf en LAB-WIN-01 con la cuenta ana entre 09:00 y 09:15 UTC del 26/09/2026. Se trata de una copia redundante; el original debe conservarse."},
            {"id": "DOC-02", "title": "Validación de la responsable · 09:12 UTC", "text": r"La responsable confirma que C:\Lab\duplicado.pdf era la copia autorizada, que el original sigue disponible y que la tarea CHG-204 ha terminado sin impacto. La IP 192.0.2.10 corresponde al equipo de trabajo aprobado para ana; el acceso de las 09:02 era esperado."},
        ]
        questions = [
            _question("account", "WIN-02: ¿qué cuenta consta en el acceso aceptado?", ["SYSTEM", "ana", "No aparece una cuenta"], 1, "TargetUserName=ana identifica la cuenta. EventID=4624 indica acceso aceptado. No identifica por sí solo a la persona.", 1, ["WIN-02"]),
            _question("proof", "WIN-03: ¿qué permite confirmar la eliminación de esa ruta?", ["Un 4625", "Solo el derecho DELETE", "4663 y 4660 con equipo, cuenta, proceso y handle coincidentes"], 2, "El 4663 aporta ObjectName y DELETE; el 4660 confirma la eliminación. Ambos coinciden en LAB-WIN-01, ana, ProcessId=0x220 y HandleId=0xabc.", 2, ["WIN-03"]),
            _question("context", "DOC-01 y DOC-02: ¿el hecho observado encaja con la autorización?", ["Sí: coinciden archivo, cuenta, equipo y horario; se conserva el original", "No: el ticket autoriza otra ruta", "Cualquier borrado demuestra un ataque"], 0, "El borrado de las 09:05 está dentro de 09:00–09:15 UTC y afecta al duplicado autorizado. La responsable confirma la conservación del original.", 3, []),
        ]
        decision = "close"
        conclusion = "Cerrar el aviso como actividad autorizada dentro del alcance del ejercicio. El borrado sí ocurrió; DOC-01 lo autoriza y DOC-02 valida el resultado y el acceso esperado. No equivale a certificar que todo el equipo esté libre de incidentes."
        required = ["WIN-02", "WIN-03"]
        stage_ids = [["WIN-01", "WIN-02"], ["WIN-03"], []]
        context = "Un compañero informa de un documento desaparecido. Tu objetivo es decidir si la operación estaba autorizada y si tuvo impacto. Puedes consultar la auditoría de objetos y la documentación de la tarea."
        coverage = r"LAB-WIN-01 · 26/09/2026 09:00–09:15 UTC. Captura sintética de Security con auditoría de acceso a objetos habilitada sobre C:\Lab. Cuenta ana; origen 192.0.2.10. La muestra contiene los eventos relevantes del aviso, no todos los eventos del equipo."
        policy = "Cierra si el borrado coincide con una autorización previa y se verifica el resultado sin impacto. Escala si hay borrado no autorizado o impacto. Investiga si faltan esas pruebas."
    else:
        events = _linux_events()
        documents = [
            {"id": "DOC-01", "title": "Inventario y cobertura de la captura", "text": "Equipo lab-linux-01; cuenta ana = UID 1000 y AUID 1000. SSH y auditd pertenecen a este mismo equipo; reloj UTC sincronizado. Auditoría activa sobre /srv/entregas durante 09:00–09:15 UTC. La sesión auditd 7 ya existía antes del intervalo; no se dispone de su autenticación inicial."},
            {"id": "DOC-02", "title": "Consulta de autorizaciones y confirmación del impacto", "text": "La responsable confirma a las 09:12 UTC que /srv/entregas/cliente.pdf era una entrega vigente y ha desaparecido. No había autorización de borrado durante este turno; la revisión de tickets está completada. La entrega queda bloqueada. Procedimiento del laboratorio: escalar un borrado confirmado sin autorización y con impacto, conservando las evidencias. La atribución personal puede investigarse después."},
        ]
        questions = [
            _question("account", "LIN-A02: ¿qué resultado registra SSH?", ["Acceso rechazado", "Acceso aceptado para ana", "Borrado de un archivo"], 1, "Accepted password for ana registra autenticación aceptada a las 09:10 UTC. No describe una operación de archivo.", 1, ["LIN-A02"]),
            _question("proof", "LIN-F01: ¿qué combinación demuestra una eliminación exitosa?", ["Solo comm=rm", "Un intento fallido de SSH", "syscall=263, success=yes, exit=0 y PATH con nametype=DELETE"], 2, "En arch=c000003e, syscall=263 es unlinkat. success=yes y exit=0 indican éxito; PATH vincula /srv/entregas/cliente.pdf. SYSCALL y PATH comparten audit(...:901).", 2, ["LIN-F01"]),
            _question("context", "Compara LIN-F01, LIN-A02 y DOC-02. ¿Qué conclusión está respaldada?", ["El SSH de las 09:10 causó el borrado de las 09:05", "El borrado precede a ese SSH; hay impacto y falta de autorización confirmados", "No se puede tomar ninguna decisión sin identificar a la persona"], 1, "El borrado ocurrió cinco minutos antes del SSH aceptado. No lo atribuimos a esa entrada posterior. DOC-02 confirma falta de autorización e impacto: basta para escalar según el procedimiento.", 3, ["LIN-A02", "LIN-F01"]),
        ]
        decision = "escalate"
        conclusion = "Escalar el borrado no autorizado con impacto en la entrega. LIN-F01 confirma la eliminación y DOC-02 confirma impacto y ausencia de autorización. El SSH de LIN-A02 es posterior: no explica ese borrado. UID/AUID identifican una cuenta; quién usó la sesión 7 queda pendiente, pero no bloquea el escalado."
        required = ["LIN-A02", "LIN-F01"]
        stage_ids = [["LIN-A01", "LIN-A02"], ["LIN-F01"], []]
        context = "Falta un documento de una entrega. El aviso lo relaciona con un acceso SSH. Comprueba primero si los horarios sostienen esa relación y después consulta impacto y autorizaciones para decidir."
        coverage = "lab-linux-01 · 26/09/2026 09:00–09:15 UTC. SSH y auditd, reloj común en UTC. Cuenta ana = UID/AUID 1000; carpeta /srv/entregas. Captura sintética de los eventos relevantes; inventario y alcance ampliado disponibles como DOC-01."
        policy = "Escala un borrado confirmado sin autorización y con impacto. No necesitas resolver la identidad humana para escalar. Cierra solo si hay autorización y resultado validados; investiga si faltan pruebas para aplicar estos criterios."
    return dict(events=events, documents=documents, questions=questions, decision=decision, conclusion=conclusion, required=required, stage_ids=stage_ids, context=context, coverage=coverage, policy=policy)


def build_workshop(mission_id):
    case = _definition(mission_id)
    meta = next(item for item in CATALOG if item["id"] == mission_id)
    return {
        "mission": {**meta, "context": case["context"], "task": "Lee las fuentes, responde las tres comprobaciones, cita las pruebas y aplica el criterio de decisión.", "hints": ["Abre un evento en Investigación. Busca el campo que respalda tu respuesta; una etiqueta del panel no sustituye al registro.", "Compara el registro con las pruebas de negocio: archivo, equipo, cuenta, hora, autorización e impacto."]},
        "stages": [{"title": title, "source": source, "prompt": prompt, "event_ids": ids} for title, source, prompt, ids in zip(
            ["Leer el acceso", "Consultar la actividad de archivos", "Pedir contexto y autorizaciones"],
            ["Autenticación", "Auditoría de archivos", "Documentación ficticia"],
            ["Comprueba el resultado y la cuenta en la fuente original.", "Busca el resultado de la operación y la ruta.", "Contrasta la operación con autorización e impacto."], case["stage_ids"])],
        "events": case["events"], "synthetic": True,
        "learning": {"version": 1, "coverage": case["coverage"], "policy": case["policy"], "documents": case["documents"], "questions": [{key: value for key, value in q.items() if key not in {"answer", "explanation"}} for q in case["questions"]]},
    }


def review_workshop(payload):
    case = _definition(payload["mission_id"])
    answers = payload.get("answers", {})
    if not isinstance(answers, dict) or set(answers) - {q["id"] for q in case["questions"]}:
        raise ValueError("Respuestas de lectura no válidas.")
    for q in case["questions"]:
        if q["id"] in answers and (not isinstance(answers[q["id"]], str) or answers[q["id"]] not in {o["id"] for o in q["options"]}):
            raise ValueError("Selecciona una opción de lectura válida.")
    evidence = payload.get("evidence_ids", [])
    documents = payload.get("document_ids", [])
    for selected, allowed in [(evidence, {e["id"] for e in case["events"]}), (documents, {d["id"] for d in case["documents"]})]:
        if not isinstance(selected, list) or len(selected) > 20 or not all(isinstance(item, str) for item in selected) or not set(selected) <= allowed:
            raise ValueError("Hay evidencias que no pertenecen a este recorrido.")
    if payload.get("decision") not in {"close", "investigate", "escalate"}:
        raise ValueError("Selecciona una decisión.")
    for name, limit in [("rationale", 4000), ("hypothesis", 2000), ("unknowns", 2000)]:
        if not isinstance(payload.get(name, ""), str) or len(payload.get(name, "")) > limit:
            raise ValueError("Notas de formato o tamaño no válido.")
    ready = len(answers) == len(case["questions"]) and set(documents) == {"DOC-01", "DOC-02"}
    feedback = []
    skills = []
    for q in case["questions"]:
        correct = answers.get(q["id"]) == q["answer"] and set(q["evidence"]) <= set(evidence)
        skills.append({"label": {"account": "Leer la autenticación", "proof": "Probar la operación", "context": "Relacionar contexto y cronología"}[q["id"]], "passed": correct})
        if q["id"] in answers:
            feedback.append({"kind": "good" if correct else "improve", "text": ("Lectura respaldada. " if correct else "Revisa tu respuesta y cita los eventos indicados. ") + q["explanation"]})
    decision_ok = payload["decision"] == case["decision"] and ready and set(case["required"]) <= set(evidence)
    skills.append({"label": "Decidir con pruebas", "passed": decision_ok})
    if not ready:
        feedback.append({"kind": "improve", "text": "Antes de ver la resolución, responde las tres comprobaciones y consulta y cita DOC-01 y DOC-02. Todas las pruebas necesarias están disponibles en las tres fuentes."})
    else:
        feedback.append({"kind": "good" if decision_ok else "improve", "text": case["conclusion"]})
    written = len(payload.get("rationale", "").strip()) >= 30
    if not written:
        feedback.append({"kind": "improve", "text": "Redacta una justificación breve con los hechos y sus referencias. Puedes corregirla después de esta revisión."})
    return {"feedback": feedback, "skills": skills, "completed": ready and all(s["passed"] for s in skills) and written,
            "resolution": case["conclusion"] if ready else "", "method": "comprobaciones locales",
            "note": "Se evalúan las respuestas seleccionadas y las pruebas citadas. El texto libre se conserva para que lo contrastes con la resolución; no recibe una calificación automática de comprensión."}
