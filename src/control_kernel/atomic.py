"""Temp file → fsync → replace. Policy and credential sidecars use this."""

from __future__ import annotations

import os
from pathlib import Path


def atomic_write_text(path: str | Path, text: str, *, mode: int | None = 0o600) -> None:
    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".tmp")
    with tmp.open("w", encoding="utf-8") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    if mode is not None:
        try:
            tmp.chmod(mode)
        except OSError:
            pass
    tmp.replace(dest)
    if mode is not None:
        try:
            dest.chmod(mode)
        except OSError:
            pass
    try:
        fd = os.open(str(dest.parent), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)
