"""Import observations captured from Linux inotify without inventing attribution."""

from __future__ import annotations

import json
from datetime import datetime, timezone


def parse_inotify(text: str) -> dict[str, object]:
    events = []
    skipped = []
    moved_from = {}
    for line_number, raw in enumerate(text.splitlines(), 1):
        if not raw.strip():
            continue
        try:
            row = json.loads(raw)
            if not isinstance(row, dict) or row.get("source") != "inotify":
                raise ValueError("No es un evento inotify.")
            stamp = datetime.fromisoformat(row["time_utc"].replace("Z", "+00:00"))
            if stamp.tzinfo is None or not isinstance(row["path"], str) or not row["path"].startswith("/"):
                raise ValueError("Hora o ruta inválida.")
            action = row["event"]
            if action not in {"CREATE", "MODIFY", "CLOSE_WRITE", "MOVED_FROM", "MOVED_TO", "DELETE"}:
                raise ValueError("Acción no admitida.")
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            skipped.append({"id": f"INO-L{line_number}", "reason": str(error), "raw": raw})
            continue
        cookie = row.get("cookie")
        if action == "MOVED_FROM":
            if cookie:
                moved_from[cookie] = row["path"]
            continue
        if action == "CLOSE_WRITE":
            continue
        previous = moved_from.pop(cookie, "") if action == "MOVED_TO" and cookie else ""
        if action == "MOVED_TO" and not previous:
            skipped.append({"id": f"INO-L{line_number}", "reason": "Destino de movimiento sin origen registrado.", "raw": raw})
            continue
        normalized = {"CREATE": "created", "MODIFY": "modified", "MOVED_TO": "renamed", "DELETE": "deleted"}[action]
        utc = stamp.astimezone(timezone.utc)
        events.append({
            "id": f"INO-L{line_number}", "timestamp": utc.timestamp(), "utc": utc.isoformat(timespec="seconds"),
            "platform": "Linux", "source": "inotify", "category": "file", "action": normalized,
            "actor": "No consta", "host": str(row.get("host") or "No consta"), "ip": "",
            "path": row["path"], "previous_path": previous, "process": "",
            "detail": "Cambio observado por inotify; no identifica cuenta ni proceso",
            "raw": raw,
        })
        if len(events) > 5000:
            raise ValueError("Demasiados eventos. Captura un intervalo menor.")
    if not events:
        raise ValueError("No hay eventos de archivo inotify reconocidos.")
    return {"events": events, "skipped": skipped, "format": "linux-inotify", "warnings": [
        "inotify observa cambios en rutas; no identifica la cuenta ni el proceso responsable.",
        "La hora corresponde a la captura en espacio de usuario, no al instante exacto del kernel.",
    ]}
