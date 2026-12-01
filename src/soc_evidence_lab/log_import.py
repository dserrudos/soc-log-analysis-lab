"""Normaliza exportaciones Linux y Windows sin convertir indicios en hechos."""

from __future__ import annotations

import os
import re
import tempfile
from datetime import datetime, timezone
from xml.etree import ElementTree as ET
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from defusedxml import ElementTree as SafeET

from soc_evidence_lab.file_activity import parse_auditd


MAX_EVENTS = 5000
MONTHS = {name: index for index, name in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1
)}
SYSLOG = re.compile(
    r"^(?P<month>[A-Za-z]{3})\s+(?P<day>\d{1,2})\s+"
    r"(?P<clock>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+sshd(?:\[\d+\])?:\s+(?P<body>.*)$"
)
ISO_SYSLOG = re.compile(
    r"^(?P<stamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+"
    r"(?P<host>\S+)\s+sshd(?:\[\d+\])?:\s+(?P<body>.*)$"
)
SSH_AUTH = re.compile(
    r"^(?P<result>Failed|Accepted) (?P<method>password|publickey|keyboard-interactive) "
    r"for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)", re.IGNORECASE
)
SSH_INVALID_USER = re.compile(r"^Invalid user (?P<user>\S+) from (?P<ip>\S+)(?:\s|$)", re.IGNORECASE)


def _utc(timestamp: datetime) -> tuple[float, str]:
    value = timestamp.astimezone(timezone.utc)
    return value.timestamp(), value.isoformat(timespec="seconds")


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _child(element, name: str):
    return next((item for item in element if _local(item.tag) == name), None)


def _event_time(value: str) -> tuple[float, str]:
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            raise ValueError
        return _utc(stamp)
    except ValueError as error:
        raise ValueError(f"Hora Windows no válida: {value!r}") from error


def parse_linux_auth(text: str, *, year: int, tz_name: str) -> dict[str, object]:
    """Lee auth.log clásico o ISO; un usuario inválido es rechazo previo a contraseña."""
    if not 2000 <= year <= 2100:
        raise ValueError("Indica un año entre 2000 y 2100 para auth.log.")
    try:
        zone = ZoneInfo(tz_name)
    except ZoneInfoNotFoundError as error:
        raise ValueError("Zona horaria IANA no reconocida.") from error
    events = []
    skipped = []
    classic_detected = False
    for line_number, raw in enumerate(text.splitlines(), 1):
        if not raw.strip():
            continue
        iso_match = ISO_SYSLOG.match(raw)
        classic_match = SYSLOG.match(raw) if not iso_match else None
        month = classic_match["month"].title() if classic_match else ""
        if not iso_match and (not classic_match or month not in MONTHS):
            skipped.append({"id": f"LNX-L{line_number}", "reason": "No es una línea sshd reconocida.", "raw": raw})
            continue
        match = iso_match or classic_match
        auth = SSH_AUTH.match(match["body"])
        invalid_user = SSH_INVALID_USER.match(match["body"]) if not auth else None
        if not auth and not invalid_user:
            skipped.append({"id": f"LNX-L{line_number}", "reason": "No describe una autenticación SSH admitida.", "raw": raw})
            continue
        try:
            if iso_match:
                stamp = datetime.fromisoformat(iso_match["stamp"].replace("Z", "+00:00"))
            else:
                classic_detected = True
                hour, minute, second = (int(piece) for piece in match["clock"].split(":"))
                stamp = datetime(year, MONTHS[month], int(match["day"]), hour, minute, second, tzinfo=zone)
            epoch, utc = _utc(stamp)
        except ValueError:
            skipped.append({"id": f"LNX-L{line_number}", "reason": "Fecha u hora no válida.", "raw": raw})
            continue
        action = "auth_failure" if invalid_user or auth["result"].lower() == "failed" else "auth_success"
        actor = invalid_user["user"] if invalid_user else auth["user"]
        ip = invalid_user["ip"] if invalid_user else auth["ip"]
        detail = "usuario inexistente · rechazado antes de contraseña" if invalid_user else f"{auth['method']} · {'rechazado' if action == 'auth_failure' else 'aceptado'}"
        events.append({
            "id": f"LNX-L{line_number}", "timestamp": epoch, "utc": utc,
            "platform": "Linux", "source": "auth.log", "category": "auth", "action": action,
            "actor": actor, "host": match["host"], "ip": ip,
            "path": "", "previous_path": "", "process": "sshd",
            "detail": detail,
            "raw": raw,
        })
        if len(events) > MAX_EVENTS:
            raise ValueError("Demasiados eventos. Exporta un intervalo menor.")
    if not events and not skipped:
        raise ValueError("El archivo está vacío.")
    return {"events": events, "skipped": skipped, "format": "linux-auth",
            "warnings": ["Las líneas clásicas de auth.log no incluyen año ni zona horaria: comprueba los valores elegidos antes de concluir."] if classic_detected else []}


def normalize_auditd(text: str) -> dict[str, object]:
    result = parse_auditd(text)
    events = []
    for event in result["events"]:
        events.append({
            "id": event["id"], "timestamp": float(event["timestamp"]), "utc": event["utc"],
            "platform": "Linux", "source": "auditd", "category": "file", "action": event["action"],
            "actor": event["actor"], "host": "No consta", "ip": "",
            "path": event["path"], "previous_path": event["previous_path"],
            "process": event["process"], "detail": event["syscall"], "raw": event["raw"],
        })
    warnings = []
    if result["invalid_lines"]:
        warnings.append(f"{result['invalid_lines']} líneas no coincidieron con el formato auditd esperado.")
    return {"events": events, "skipped": result["skipped"], "format": "linux-auditd", "warnings": warnings}


def _windows_elements(text: str):
    text = re.sub(r"<\?xml[^>]*\?>", "", text.lstrip("\ufeff"))
    try:
        root = SafeET.fromstring(f"<Events>{text}</Events>")
    except ET.ParseError as error:
        raise ValueError(f"XML de eventos no válido: {error}") from error
    return [item for item in root.iter() if _local(item.tag) == "Event"]


def parse_windows_xml(text: str) -> dict[str, object]:
    """Admite XML exportado de Windows Security y Sysmon."""
    elements = _windows_elements(text)
    if not elements:
        raise ValueError("El XML no contiene elementos Event de Windows.")
    if len(elements) > MAX_EVENTS:
        raise ValueError("Demasiados eventos. Exporta un intervalo menor.")
    events = []
    skipped = []
    delete_access: dict[tuple[str, str, str, str], list[dict[str, object]]] = {}
    for ordinal, element in enumerate(elements, 1):
        system = _child(element, "System")
        data_block = _child(element, "EventData")
        if system is None:
            skipped.append({"id": f"WIN-{ordinal}", "reason": "Falta System.", "raw": ET.tostring(element, encoding="unicode")})
            continue
        data = {item.attrib.get("Name", ""): item.text or "" for item in data_block} if data_block is not None else {}
        event_id_node = _child(system, "EventID")
        record_node = _child(system, "EventRecordID")
        computer_node = _child(system, "Computer")
        provider_node = _child(system, "Provider")
        clock_node = _child(system, "TimeCreated")
        number = (event_id_node.text or "") if event_id_node is not None else ""
        record = (record_node.text or str(ordinal)) if record_node is not None else str(ordinal)
        host = (computer_node.text or "No consta") if computer_node is not None else "No consta"
        provider = provider_node.attrib.get("Name", "") if provider_node is not None else ""
        source = "Sysmon" if "Sysmon" in provider else "Security"
        raw = ET.tostring(element, encoding="unicode")
        event_key = f"WIN-{record}-{ordinal}"
        if clock_node is None or not clock_node.attrib.get("SystemTime"):
            skipped.append({"id": event_key, "reason": "Falta TimeCreated.", "raw": raw})
            continue
        try:
            epoch, utc = _event_time(clock_node.attrib["SystemTime"])
        except ValueError:
            skipped.append({"id": event_key, "reason": "Hora Windows no válida.", "raw": raw})
            continue
        actor = data.get("TargetUserName") if number in {"4624", "4625"} else data.get("SubjectUserName") or data.get("User")
        actor = actor or "No consta"
        process = data.get("ProcessName") or data.get("Image") or ""
        path = data.get("ObjectName") or data.get("TargetFilename") or ""
        ip = data.get("IpAddress", "")
        category = "auth" if number in {"4624", "4625"} else "file"
        action = ""
        detail = f"Evento Windows {number}"
        if source == "Security" and number == "4624":
            action = "auth_success"
            detail = f"Inicio de sesión correcto · tipo {data.get('LogonType', '?')}"
        elif source == "Security" and number == "4625":
            action = "auth_failure"
            detail = f"Inicio de sesión fallido · tipo {data.get('LogonType', '?')}"
        elif source == "Security" and number == "4663" and path:
            try:
                mask = int(data.get("AccessMask", "0"), 0)
            except ValueError:
                mask = 0
            if mask & 0x10000:
                action = "delete_access"
                detail = "Se usó el derecho DELETE; falta confirmar borrado"
            elif mask & 0x6:
                action = "write_access"
                detail = "Se usó un derecho de escritura; no prueba cambio de contenido"
        elif source == "Security" and number == "4660":
            action = "deleted_unknown_path"
            detail = "Objeto eliminado; este evento no contiene la ruta"
        elif source == "Sysmon" and number == "11" and path:
            action = "created_or_overwritten"
            detail = "Archivo creado o sobrescrito (Sysmon no distingue ambos)"
        elif source == "Sysmon" and number in {"23", "26"} and path:
            action = "deleted"
            detail = "Archivo eliminado según Sysmon"
        if not action:
            skipped.append({"id": event_key, "reason": f"Evento {number} sin acción admitida o sin ruta necesaria.", "raw": raw})
            continue
        event = {
            "id": event_key, "timestamp": epoch, "utc": utc,
            "platform": "Windows", "source": source, "category": category, "action": action,
            "actor": actor, "host": host, "ip": ip, "path": path, "previous_path": "",
            "process": process, "detail": detail, "raw": raw,
        }
        events.append(event)
        if action == "delete_access":
            key = (host, data.get("HandleId", ""), actor, data.get("ProcessId", ""))
            if key[1]:
                delete_access.setdefault(key, []).append(event)
        if action == "deleted_unknown_path":
            key = (host, data.get("HandleId", ""), actor, data.get("ProcessId", ""))
            candidates = delete_access.get(key, []) if key[1] else []
            candidates = [item for item in candidates if 0 <= epoch - item["timestamp"] <= 300]
            if len(candidates) == 1:
                earlier = candidates[0]
                earlier["action"] = "deleted"
                earlier["detail"] = "Borrado confirmado por 4663 + 4660 (mismo handle, cuenta y proceso)"
                earlier["raw"] += "\n" + raw
                events.pop()  # un único hecho, con ambas fuentes
    return {"events": events, "skipped": skipped, "format": "windows-xml", "warnings": [
        "4663 con DELETE solo indica uso del derecho; 4660 o Sysmon confirma el borrado.",
        "Las acciones se atribuyen a cuentas registradas, no a personas.",
    ]}


def parse_windows_evtx(content: bytes) -> dict[str, object]:
    if not content.startswith(b"ElfFile"):
        raise ValueError("El archivo no tiene la cabecera de un EVTX válido.")
    try:
        from Evtx.Evtx import Evtx
    except ImportError as error:
        raise ValueError("Falta python-evtx. Instala las dependencias del proyecto.") from error
    path = None
    try:
        with tempfile.NamedTemporaryFile(prefix="soc-evidence-", suffix=".evtx", delete=False) as temporary:
            temporary.write(content)
            path = temporary.name
        records = []
        with Evtx(path) as log:
            for record in log.records():
                records.append(record.xml())
                if len(records) > MAX_EVENTS:
                    raise ValueError("Demasiados eventos EVTX. Exporta un intervalo menor.")
        result = parse_windows_xml("\n".join(records))
        result["format"] = "windows-evtx"
        return result
    except ValueError:
        raise
    except Exception as error:
        raise ValueError(f"No se pudo leer el EVTX: {type(error).__name__}.") from error
    finally:
        if path:
            os.unlink(path)
