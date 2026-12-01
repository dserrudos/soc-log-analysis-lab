"""Comprobación manual de un EVTX local; nunca imprime datos del registro."""

import sys
from collections import Counter
from pathlib import Path

from soc_evidence_lab.log_import import parse_windows_evtx


if __name__ == "__main__":
    result = parse_windows_evtx(Path(sys.argv[1]).read_bytes())
    print("Eventos admitidos:", len(result["events"]))
    print("Omitidos:", len(result["skipped"]))
    print("Acciones:", dict(Counter(event["action"] for event in result["events"])))
