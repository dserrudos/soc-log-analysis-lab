"""Capture kernel inotify events for disposable files in one lab folder."""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import select
import socket
import struct
from datetime import datetime, timezone
from pathlib import Path


FLAGS = {
    0x00000100: "CREATE",
    0x00000002: "MODIFY",
    0x00000008: "CLOSE_WRITE",
    0x00000040: "MOVED_FROM",
    0x00000080: "MOVED_TO",
    0x00000200: "DELETE",
}
MASK = sum(FLAGS)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("lab_folder", type=Path)
    args = parser.parse_args()
    folder = args.lab_folder.resolve(strict=True)
    if not folder.is_dir() or not folder.name.startswith("soc-evidence-lab-real-") or folder.parent != Path.home():
        parser.error("Choose an existing soc-evidence-lab-real-* folder directly in your home directory.")

    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
    if fd < 0:
        raise OSError(ctypes.get_errno(), "inotify_init1 failed")
    try:
        watch = libc.inotify_add_watch(fd, os.fsencode(folder), MASK)
        if watch < 0:
            raise OSError(ctypes.get_errno(), "inotify_add_watch failed")

        created = folder / "captura-linux.txt"
        renamed = folder / "captura-linux-renombrado.txt"
        with created.open("x", encoding="utf-8") as stream:
            stream.write("Archivo creado para observar eventos reales.\n")
            stream.flush()
            os.fsync(stream.fileno())
        with created.open("a", encoding="utf-8") as stream:
            stream.write("Segunda escritura para observar una modificación.\n")
            stream.flush()
            os.fsync(stream.fileno())
        created.rename(renamed)
        renamed.unlink()
        with (folder / "inventario-linux.txt").open("a", encoding="utf-8") as stream:
            stream.write("Modificación observada con inotify: " + datetime.now(timezone.utc).isoformat() + "\n")
            stream.flush()
            os.fsync(stream.fileno())

        rows = []
        while select.select([fd], [], [], 0.3)[0]:
            data = os.read(fd, 65536)
            offset = 0
            while offset + 16 <= len(data):
                _, mask, cookie, length = struct.unpack_from("iIII", data, offset)
                name = data[offset + 16 : offset + 16 + length].split(b"\0", 1)[0].decode("utf-8", "replace")
                offset += 16 + length
                if not name:
                    continue
                for bit, label in FLAGS.items():
                    if mask & bit:
                        rows.append({
                            "source": "inotify", "time_utc": datetime.now(timezone.utc).isoformat(),
                            "host": socket.gethostname(), "path": str(folder / name),
                            "event": label, "cookie": cookie,
                        })
        output = folder / "linux-file-inotify.jsonl"
        with output.open("x", encoding="utf-8") as stream:
            for row in rows:
                stream.write(json.dumps(row, ensure_ascii=False) + "\n")
        print(f"Captured {len(rows)} kernel events in {output}")
    finally:
        os.close(fd)


if __name__ == "__main__":
    main()
