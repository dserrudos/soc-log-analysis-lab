"""Escenarios SOC sintéticos, creados localmente y validados por parsers reales."""

from __future__ import annotations

import random
import time
from datetime import datetime, timezone
from xml.etree import ElementTree as ET

from soc_evidence_lab.file_activity import parse_auditd
from soc_evidence_lab.log_import import normalize_auditd, parse_linux_auth, parse_windows_xml


CATALOG = [
    {"id": "linux-auth", "title": "¿Contraseña olvidada o acceso sospechoso?", "system": "Linux · SSH", "level": "Inicial", "goal": "Relacionar intentos fallidos y un acceso correcto sin atribuirlo automáticamente a un atacante.", "question": "¿Qué muestran los registros y qué no permiten confirmar?"},
    {"id": "linux-auth-failures", "title": "Rechazos SSH sin acceso aceptado", "system": "Linux · SSH", "level": "Inicial", "goal": "Distinguir intentos rechazados de una entrada confirmada.", "question": "¿Hay un acceso SSH aceptado en esta exportación? ¿Qué no permite descartar?"},
    {"id": "linux-files", "title": "¿Qué pasó con el documento?", "system": "Linux · auditd", "level": "Inicial", "goal": "Reconstruir creación, cambio de tamaño y borrado a partir de eventos auditd.", "question": "¿Qué acciones constan como exitosas y qué evidencia respalda cada una?"},
    {"id": "linux-files-open", "title": "Documento alterado sin borrado registrado", "system": "Linux · auditd", "level": "Inicial", "goal": "Distinguir creación y modificación de una eliminación que no aparece en el intervalo.", "question": "¿Qué operaciones constan y qué parte del aviso sigue sin probarse?"},
    {"id": "windows-files", "title": "¿Borrado confirmado en Windows?", "system": "Windows · Security", "level": "Inicial", "goal": "Distinguir un derecho DELETE, un borrado confirmado y un acceso de escritura.", "question": "¿Qué evento confirma el borrado y qué afirmaciones serían excesivas?"},
    {"id": "windows-right-only", "title": "Derecho DELETE sin borrado confirmado", "system": "Windows · Security", "level": "Inicial", "goal": "Evitar convertir un derecho DELETE en una eliminación confirmada.", "question": "¿Qué demuestra 4663 sin un 4660 correlacionado?"},
]


def _linux_auth(*, include_success: bool = True) -> dict[str, object]:
    rng = random.SystemRandom()
    user = rng.choice(["ana", "marcos", "estudiante"])
    host = rng.choice(["lab-linux-01", "lab-linux-02"])
    ip = rng.choice(["203.0.113.44", "203.0.113.78", "198.51.100.27"])
    now = datetime.now(timezone.utc).replace(microsecond=0)
    start = int(now.timestamp()) - 900
    lines = []
    for index in range(rng.randint(4, 6)):
        moment = datetime.fromtimestamp(start + index * rng.randint(8, 17), timezone.utc)
        lines.append(f"{moment.strftime('%b %d %H:%M:%S')} {host} sshd[{7200 + index}]: Failed password for {user} from {ip} port {51000 + index} ssh2")
    if include_success:
        moment = datetime.fromtimestamp(start + 720, timezone.utc)
        lines.append(f"{moment.strftime('%b %d %H:%M:%S')} {host} sshd[7299]: Accepted password for {user} from {ip} port 51999 ssh2")
    raw = "\n".join(lines)
    return {"format": "linux-auth", "result": parse_linux_auth(raw, year=now.year, tz_name="UTC"), "raw": raw}


def _linux_files(*, include_delete: bool = True) -> dict[str, object]:
    rng = random.SystemRandom()
    serial = rng.randint(1000, 9000)
    epoch = int(time.time()) - 600
    path = f"/home/estudiante/documentos/{rng.choice(['informe', 'inventario', 'notas'])}.txt"
    lines = []
    operations = [
        (0, "257", "CREATE", "touch", "/usr/bin/touch"),
        (180, "76", "NORMAL", "truncate", "/usr/bin/truncate"),
    ]
    if include_delete:
        operations.append((360, "263", "DELETE", "rm", "/usr/bin/rm"))
    for offset, syscall, kind, process, exe in operations:
        stamp = f"{epoch + offset}.000:{serial + offset // 180}"
        lines.append(f'type=SYSCALL msg=audit({stamp}): arch=c000003e syscall={syscall} success=yes exit=3 auid=1000 uid=1000 comm="{process}" exe="{exe}" key="soc_lab_synthetic"')
        lines.append(f'type=PATH msg=audit({stamp}): item=0 name="{path}" inode={12000 + offset} nametype={kind}')
    raw = "\n".join(lines)
    parsed = parse_auditd(raw)
    events = [{
        "id": event["id"], "timestamp": float(event["timestamp"]), "utc": event["utc"],
        "platform": "Linux", "source": "auditd", "category": "file", "action": event["action"],
        "actor": event["actor"], "host": "lab-linux-sintetico", "ip": "", "path": event["path"],
        "previous_path": event["previous_path"], "process": event["process"], "detail": event["syscall"], "raw": event["raw"],
    } for event in parsed["events"]]
    return {"format": "linux-auditd", "result": {"events": events, "skipped": parsed["skipped"], "warnings": []}, "raw": raw}


def _windows_files(*, include_confirmed_delete: bool = True) -> dict[str, object]:
    rng = random.SystemRandom()
    user = rng.choice(["ana", "marcos", "estudiante"])
    host = rng.choice(["LAB-WIN-01", "LAB-WIN-02"])
    ip = rng.choice(["203.0.113.44", "198.51.100.27", "192.0.2.36"])
    path = f"C:\\Users\\{user}\\Documents\\informe.txt"
    now = int(time.time())
    records = [
        ("Security", "4625", 1, {"TargetUserName": user, "IpAddress": ip, "LogonType": "3"}),
        ("Security", "4625", 2, {"TargetUserName": user, "IpAddress": ip, "LogonType": "3"}),
        ("Security", "4624", 3, {"TargetUserName": user, "IpAddress": ip, "LogonType": "3"}),
        ("Security", "4663", 4, {"SubjectUserName": user, "ObjectName": path, "AccessMask": "0x10000", "HandleId": "0xabc1", "ProcessId": "0x220", "ProcessName": "C:\\Windows\\explorer.exe"}),
    ]
    if include_confirmed_delete:
        records.append(("Security", "4660", 5, {"SubjectUserName": user, "HandleId": "0xabc1", "ProcessId": "0x220"}))
    records.append(("Security", "4663", 6, {"SubjectUserName": user, "ObjectName": f"C:\\Users\\{user}\\Documents\\borrador.txt", "AccessMask": "0x2", "ProcessName": "C:\\Windows\\notepad.exe"}))
    root = ET.Element("Events")
    for provider, event_id, offset, data in records:
        event = ET.SubElement(root, "Event")
        system = ET.SubElement(event, "System")
        ET.SubElement(system, "Provider", {"Name": "Microsoft-Windows-Security-Auditing" if provider == "Security" else "Microsoft-Windows-Sysmon"})
        ET.SubElement(system, "EventID").text = event_id
        ET.SubElement(system, "EventRecordID").text = str(700 + offset)
        ET.SubElement(system, "TimeCreated", {"SystemTime": datetime.fromtimestamp(now - 600 + offset * 60, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")})
        ET.SubElement(system, "Computer").text = host
        event_data = ET.SubElement(event, "EventData")
        for key, value in data.items():
            ET.SubElement(event_data, "Data", {"Name": key}).text = value
    raw = ET.tostring(root, encoding="unicode")
    return {"format": "windows-xml", "result": parse_windows_xml(raw), "raw": raw}


def list_scenarios() -> list[dict[str, str]]:
    return [dict(item) for item in CATALOG]


def generate_scenario(scenario_id: object) -> dict[str, object]:
    builders = {
        "linux-auth": _linux_auth,
        "linux-auth-failures": lambda: _linux_auth(include_success=False),
        "linux-files": _linux_files,
        "linux-files-open": lambda: _linux_files(include_delete=False),
        "windows-files": _windows_files,
        "windows-right-only": lambda: _windows_files(include_confirmed_delete=False),
    }
    if not isinstance(scenario_id, str) or scenario_id not in builders:
        raise ValueError("Elige uno de los escenarios disponibles.")
    scenario = next(item for item in CATALOG if item["id"] == scenario_id)
    generated = builders[scenario_id]()
    result = generated["result"]
    return {
        "scenario": {**scenario, "format": generated["format"], "answer": _answers()[scenario_id]},
        "events": result["events"], "skipped": result.get("skipped", []), "warnings": result.get("warnings", []),
        "synthetic": True,
    }


def _answers() -> dict[str, str]:
    return {
        "linux-auth": "Hecho: la misma cuenta recibió varios rechazos y después un acceso correcto desde la misma IP. Límite: el patrón merece revisión, pero estos registros por sí solos no demuestran ataque, identidad humana ni que la contraseña se olvidara.",
        "linux-auth-failures": "Hecho: esta exportación muestra intentos SSH rechazados y ningún acceso aceptado. Límite: eso no descarta otros métodos, sistemas o intervalos que no estén en los datos.",
        "linux-files": "Hechos: auditd registra creación, truncado y borrado exitosos sobre la misma ruta. Límite: el registro identifica una cuenta y procesos, no la persona que los usó ni su intención.",
        "linux-files-open": "Hechos: auditd registra creación y truncado, pero no un borrado en esta exportación. Límite: la ausencia de ese evento no demuestra que el archivo nunca se eliminó; comprueba la cobertura y el intervalo.",
        "windows-files": "Hecho: el evento 4663 con derecho DELETE y 4660 relacionado confirma el borrado; el otro 4663 solo demuestra uso de un derecho de escritura. Límite: la cuenta registrada no prueba qué persona la utilizó.",
        "windows-right-only": "Hecho: 4663 muestra uso del derecho DELETE, pero sin 4660 correlacionado no hay confirmación del borrado en esta exportación. Comprueba otros eventos y la cobertura de auditoría.",
    }
