"""Restart this user's local lab process without printing or storing its AI key."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path


def main() -> None:
    port = "18081"
    match = [b"-m", b"soc_evidence_lab.main", b"--serve", b"--port", port.encode()]
    candidates = []
    for process in Path("/proc").iterdir():
        if not process.name.isdigit():
            continue
        try:
            parts = (process / "cmdline").read_bytes().strip(b"\0").split(b"\0")
            if parts[-5:] == match and (process / "status").read_text().split("Uid:\t", 1)[1].split()[0] == str(os.getuid()):
                candidates.append(process)
        except (OSError, IndexError):
            continue
    if len(candidates) != 1:
        raise RuntimeError(f"Expected exactly one local server, found {len(candidates)}")
    process = candidates[0]
    entries = (process / "environ").read_bytes().split(b"\0")
    environment = os.environ.copy()
    for entry in entries:
        key, _, value = entry.partition(b"=")
        if key in {b"AI_API_KEY", b"OPENROUTER_API_KEY", b"AI_MODEL", b"AI_BASE_URL"}:
            environment[os.fsdecode(key)] = os.fsdecode(value)
    environment["PYTHONPATH"] = "src"
    os.kill(int(process.name), signal.SIGTERM)
    for _ in range(40):
        if not process.exists() or "State:\tZ" in (process / "status").read_text():
            break
        time.sleep(0.1)
    else:
        raise RuntimeError("Previous server did not stop")
    project = Path(__file__).resolve().parent.parent
    with Path("/tmp/soc-evidence-lab-18081.log").open("ab") as log:
        new = subprocess.Popen(
            [str(project / ".venv/bin/python"), "-m", "soc_evidence_lab.main", "--serve", "--port", port],
            cwd=project, env=environment, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
            start_new_session=True,
        )
    time.sleep(1)
    if new.poll() is not None:
        raise RuntimeError("New server exited; check its local log")
    print(f"Server restarted (PID {new.pid})")


if __name__ == "__main__":
    main()
