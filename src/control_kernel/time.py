from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path


def iso_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def parse_iso(value: str) -> str:
    """Normalize a CLI/HTTP timestamp. Naive values are treated as UTC."""
    text = (value or "").strip()
    if not text:
        raise ValueError("empty timestamp")
    parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.replace(microsecond=0).isoformat()


class PolicyClock:
    """Trusted policy time. Wall-clock rollback cannot go below the watermark.

    The in-memory watermark always advances; the on-disk copy is rewritten only
    when it moved by at least ``persist_interval`` seconds (default 1s, which at
    second granularity means "when it changed"). Explicit ``wall`` values are
    always persisted so tests and replays stay deterministic.
    """

    def __init__(self, path: str | Path, *, persist_interval: float = 1.0) -> None:
        self.path = Path(path)
        self.watermark = ""
        self.persist_interval = persist_interval
        self._persisted = ""
        self._dir_ready = False
        if self.path.exists():
            self.watermark = self.path.read_text(encoding="utf-8").strip()
            self._persisted = self.watermark
            self._dir_ready = True

    def now(self, wall: str | None = None) -> str:
        candidate = wall or iso_now()
        if self.watermark and candidate < self.watermark:
            return self.watermark
        if candidate != self.watermark:
            self.watermark = candidate
            if wall is not None or self._should_persist(candidate):
                self._persist()
        return self.watermark

    def flush(self) -> None:
        if self.watermark and self.watermark != self._persisted:
            self._persist()

    def _should_persist(self, candidate: str) -> bool:
        if not self._persisted:
            return True
        try:
            delta = datetime.fromisoformat(candidate) - datetime.fromisoformat(self._persisted)
        except ValueError:
            return True
        return delta.total_seconds() >= self.persist_interval

    def _persist(self) -> None:
        if not self._dir_ready:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._dir_ready = True
        self.path.write_text(self.watermark + "\n", encoding="utf-8")
        self._persisted = self.watermark
