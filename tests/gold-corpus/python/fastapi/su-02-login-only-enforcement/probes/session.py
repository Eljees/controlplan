from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from _kit import fact_session_after_suspend


def run(cls: type) -> dict:
    return fact_session_after_suspend(cls)
