"""Lectura conservadora de eventos de archivo exportados de Linux auditd."""

from __future__ import annotations

import re
import shlex
from collections import OrderedDict
from datetime import datetime, timezone


LINE = re.compile(r"^type=(?P<kind>[A-Z_]+) msg=audit\((?P<stamp>\d+(?:\.\d+)?):(?P<serial>\d+)\):\s*(?P<fields>.*)$")
MAX_EVENTS = 5000
# Números del kernel Linux para x86_64 y AArch64; un número de otra
# arquitectura nunca se interpreta usando una de estas tablas.
SYSCALLS = {
    "c000003e": {
        "2": "open", "76": "truncate", "77": "ftruncate", "82": "rename",
        "83": "mkdir", "84": "rmdir", "85": "creat", "86": "link",
        "87": "unlink", "88": "symlink", "257": "openat", "258": "mkdirat",
        "263": "unlinkat", "264": "renameat", "265": "linkat",
        "266": "symlinkat", "316": "renameat2",
    },
    "c00000b7": {
        "34": "mkdirat", "35": "unlinkat", "36": "symlinkat",
        "37": "linkat", "45": "truncate", "46": "ftruncate",
        "56": "openat", "276": "renameat2",
    },
}
CREATE_CALLS = {"open", "openat", "creat", "mkdir", "mkdirat"}
DELETE_CALLS = {"unlink", "unlinkat", "rmdir"}
MODIFY_CALLS = {"truncate", "ftruncate"}
RENAME_CALLS = {"rename", "renameat", "renameat2"}


def _fields(value: str) -> dict[str, str]:
    try:
        parts = shlex.split(value)
    except ValueError:
        return {}
    return dict(part.split("=", 1) for part in parts if "=" in part)


def _utc(stamp: str) -> str:
    try:
        return datetime.fromtimestamp(float(stamp), timezone.utc).isoformat(timespec="seconds")
    except (ValueError, OverflowError, OSError):
        return "fecha no válida"


def parse_auditd(text: str) -> dict[str, object]:
    """Devuelve acciones y omisiones con su fuente, sin adivinar semántica.

    Acepta líneas SYSCALL y PATH unidas por marca de tiempo e ID de auditoría.
    Una apertura para escritura no prueba que el contenido cambiara.
    """
    if not text.strip():
        raise ValueError("El archivo está vacío.")
    groups: OrderedDict[tuple[str, str], dict[str, object]] = OrderedDict()
    recognized = 0
    invalid_lines = 0
    for raw in text.splitlines():
        if not raw.strip():
            continue
        match = LINE.match(raw.strip())
        if not match:
            invalid_lines += 1
            continue
        recognized += 1
        key = (match["stamp"], match["serial"])
        group = groups.setdefault(key, {"syscall": {}, "paths": [], "raw": []})
        group["raw"].append(raw)
        fields = _fields(match["fields"])
        if match["kind"] == "SYSCALL":
            group["syscall"] = fields
        elif match["kind"] == "PATH":
            group["paths"].append(fields)
    if not recognized:
        raise ValueError("No se reconocen líneas auditd (type=SYSCALL / type=PATH).")

    events: list[dict[str, str]] = []
    skipped: list[dict[str, str]] = []

    for (stamp, serial), group in groups.items():
        syscall = group["syscall"]
        source = "\n".join(group["raw"])
        source_id = f"AUD-{serial}-{stamp.replace('.', '-')}"

        def skip(reason: str) -> None:
            skipped.append({"id": source_id, "reason": reason, "raw": source})

        if not syscall:
            skip("Falta la línea SYSCALL.")
            continue
        if syscall.get("success") != "yes":
            skip("La operación no consta como exitosa.")
            continue
        raw_call = syscall.get("syscall", "")
        arch = syscall.get("arch", "").lower()
        if raw_call.isdigit():
            table = SYSCALLS.get(arch)
            if table is None:
                skip("Arquitectura no compatible o ausente para una llamada numérica.")
                continue
            call = table.get(raw_call, "")
        else:
            call = raw_call
        if not call:
            skip("Llamada del sistema todavía no compatible.")
            continue

        paths = [path for path in group["paths"] if path.get("name") not in {None, "", "(null)", "?"}]
        if not paths:
            skip("Falta una ruta de archivo utilizable.")
            continue

        auid = syscall.get("auid", "")
        uid = syscall.get("uid", "")
        actor = auid if auid and auid not in {"4294967295", "unset", "-1"} else uid
        if not actor:
            actor = "desconocido"
        elif actor.isdigit():
            actor = f"UID {actor}"

        def add(action: str, path: dict[str, str], previous_path: str = "") -> None:
            events.append({
                "id": f"{source_id}-{path.get('item', '0')}",
                "timestamp": stamp,
                "utc": _utc(stamp),
                "action": action,
                "path": path["name"],
                "previous_path": previous_path,
                "actor": actor,
                "process": syscall.get("comm", "desconocido"),
                "executable": syscall.get("exe", ""),
                "syscall": call,
                "raw": source,
            })
            if len(events) > MAX_EVENTS:
                raise ValueError("El archivo supera el límite de 5000 acciones. Exporta un intervalo menor.")

        if call in RENAME_CALLS:
            old = [path for path in paths if path.get("nametype") == "DELETE"]
            new = [path for path in paths if path.get("nametype") == "CREATE"]
            if len(old) == 1 and len(new) == 1:
                add("renamed", new[0], old[0]["name"])
            else:
                skip("Renombrado sin un par único de rutas antigua y nueva.")
            continue

        before = len(events)
        for path in paths:
            kind = path.get("nametype", "")
            if kind == "CREATE" and call in CREATE_CALLS:
                add("created", path)
            elif kind == "DELETE" and call in DELETE_CALLS:
                add("deleted", path)
            elif call in MODIFY_CALLS and kind in {"NORMAL", "UNKNOWN", ""}:
                add("modified", path)
        if len(events) == before:
            skip("El registro no basta para confirmar creación, modificación o eliminación.")

    stamps = [stamp for stamp, _ in groups]
    return {
        "events": events,
        "skipped": skipped,
        "recognized_lines": recognized,
        "invalid_lines": invalid_lines,
        "groups": len(groups),
        "range_utc": {"from": _utc(min(stamps, key=float)), "to": _utc(max(stamps, key=float))},
    }
