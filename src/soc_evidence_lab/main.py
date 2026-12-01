"""Servidor local para el prototipo de SOC Evidence Lab."""

from __future__ import annotations

import argparse
import base64
import binascii
import json
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from soc_evidence_lab.evidence import review_conclusion
from soc_evidence_lab.assistant import ai_status, analyze_events, review_mission_with_ai
from soc_evidence_lab.file_activity import parse_auditd
from soc_evidence_lab.inotify_import import parse_inotify
from soc_evidence_lab.log_import import normalize_auditd, parse_linux_auth, parse_windows_evtx, parse_windows_xml
from soc_evidence_lab.scenarios import generate_scenario, list_scenarios
from soc_evidence_lab.missions import build_mission, list_missions, review_mission


WEB_ROOT = Path(__file__).resolve().parent / "web"


def make_server(port: int) -> ThreadingHTTPServer:
    """Crea un servidor accesible solo desde el equipo local."""
    class Handler(SimpleHTTPRequestHandler):
        def __init__(self, *args: object, **kwargs: object) -> None:
            super().__init__(*args, directory=str(WEB_ROOT), **kwargs)

        def end_headers(self) -> None:
            if self.path.split("?", 1)[0].endswith((".html", ".css", ".js")):
                self.send_header("Cache-Control", "no-store")
            super().end_headers()

        def do_POST(self) -> None:
            if self.path not in {"/api/review", "/api/files/import", "/api/import", "/api/ai/analyze", "/api/scenarios/generate", "/api/missions/start", "/api/missions/review", "/api/missions/ai-review"}:
                self.send_error(404)
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                limit = 8_000_000 if self.path == "/api/import" else (1_000_000 if self.path == "/api/files/import" else (64_000 if self.path in {"/api/ai/analyze", "/api/missions/ai-review"} else 8192))
                if not 0 < length <= limit:
                    raise ValueError(f"El contenido debe tener entre 1 y {limit} bytes.")
                payload = json.loads(self.rfile.read(length))
                if self.path == "/api/missions/start":
                    self._send_json(200, build_mission(payload.get("mission_id")))
                    return
                if self.path == "/api/missions/review":
                    self._send_json(200, review_mission(payload))
                    return
                if self.path == "/api/missions/ai-review":
                    self._send_json(200, review_mission_with_ai(payload))
                    return
                if self.path == "/api/scenarios/generate":
                    self._send_json(200, generate_scenario(payload.get("scenario_id")))
                    return
                if self.path == "/api/ai/analyze":
                    result = analyze_events(payload.get("events"), anonymize=payload.get("anonymize", True))
                    self._send_json(200, result)
                    return
                if self.path == "/api/import":
                    format_name = payload["format"]
                    if format_name == "windows-evtx":
                        encoded = payload["content_base64"]
                        if not isinstance(encoded, str):
                            raise ValueError("El EVTX debe enviarse como archivo binario.")
                        binary = base64.b64decode(encoded, validate=True)
                        if len(binary) > 5_000_000:
                            raise ValueError("El EVTX supera el límite de 5 MB de esta versión.")
                        result = parse_windows_evtx(binary)
                    else:
                        content = payload["content"]
                        if not isinstance(content, str):
                            raise ValueError("El registro debe ser texto UTF-8.")
                        if format_name == "linux-auditd":
                            result = normalize_auditd(content)
                        elif format_name == "linux-inotify":
                            result = parse_inotify(content)
                        elif format_name == "linux-auth":
                            result = parse_linux_auth(content, year=int(payload["year"]), tz_name=payload["timezone"])
                        elif format_name == "windows-xml":
                            result = parse_windows_xml(content)
                        else:
                            raise ValueError("Formato de registro no admitido.")
                    self._send_json(200, result)
                    return
                if self.path == "/api/files/import":
                    content = payload["content"]
                    if not isinstance(content, str):
                        raise ValueError("El registro debe ser texto UTF-8.")
                    self._send_json(200, parse_auditd(content))
                    return
                conclusion = payload["conclusion"]
                selected = payload.get("selected_ids", [])
                if not isinstance(conclusion, str) or not isinstance(selected, list):
                    raise ValueError("Formato de revisión incorrecto.")
                if not all(isinstance(item, str) for item in selected):
                    raise ValueError("Los identificadores deben ser texto.")
                if not conclusion.strip():
                    raise ValueError("Escribe primero tu conclusión.")
            except (ValueError, KeyError, TypeError, UnicodeDecodeError, binascii.Error) as error:
                self._send_json(400, {"error": str(error)})
                return
            feedback = review_conclusion(conclusion, selected)
            self._send_json(200, {"feedback": [item.to_dict() for item in feedback]})

        def do_GET(self) -> None:
            if self.path == "/api/ai/status":
                self._send_json(200, ai_status())
                return
            if self.path == "/api/scenarios":
                self._send_json(200, {"scenarios": list_scenarios()})
                return
            if self.path == "/api/missions":
                self._send_json(200, {"missions": list_missions()})
                return
            super().do_GET()

        def _send_json(self, status: int, payload: dict[str, object]) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

    handler = Handler
    return ThreadingHTTPServer(("127.0.0.1", port), handler)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="SOC Evidence Lab")
    parser.add_argument("--serve", action="store_true", help="abre el laboratorio en localhost")
    parser.add_argument("--port", type=int, default=8080, help="puerto local")
    args = parser.parse_args(argv)
    if not args.serve:
        print("SOC Evidence Lab preparado. Ejecuta con --serve para abrir el caso.")
        return
    server = make_server(args.port)
    print(f"Laboratorio disponible en http://127.0.0.1:{args.port}")
    print("Pulsa Ctrl+C para detenerlo.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nLaboratorio detenido.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
