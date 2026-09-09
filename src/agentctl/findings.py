"""Evidence grades on findings. Accuracy > more packs (ADR 0008).

Unresolved must not become FAIL. HIGH requires executable or replay evidence.
"""

from __future__ import annotations

from typing import Any, Literal

EvidenceGrade = Literal["E0", "E1", "E2", "E3", "E4"]
FindingClass = Literal["missing", "broken", "unverified", "verified"]
Ladder = Literal["DISCOVERED", "RESOLVED", "CONNECTED", "VERIFIED"]

GRADES: tuple[EvidenceGrade, ...] = ("E0", "E1", "E2", "E3", "E4")

_WORDING: dict[EvidenceGrade, str] = {
    "E0": "Potential",
    "E1": "Appears",
    "E2": "Observed implementation does not",
    "E3": "Verification failed",
    "E4": "Observed failure",
}


def classify(*, ok: bool | None, missing: bool = False) -> FindingClass:
    if ok is True:
        return "verified"
    if ok is False:
        return "broken"
    if missing:
        return "missing"
    return "unverified"


def grade_executable(*, ok: bool | None) -> EvidenceGrade:
    """Duck-typed / in-process workflow probe."""
    if ok is None:
        return "E0"
    return "E3"


def grade_resolved_route() -> EvidenceGrade:
    return "E2"


def ladder_for(grade: EvidenceGrade) -> Ladder:
    if grade in ("E3", "E4"):
        return "VERIFIED"
    if grade == "E2":
        return "CONNECTED"
    if grade == "E1":
        return "RESOLVED"
    return "DISCOVERED"


def statement(expected: str, *, ok: bool | None, grade: EvidenceGrade) -> str:
    if ok is True:
        return expected
    if ok is None:
        if grade == "E0":
            return f"Potential gap: {expected}"
        if grade == "E1":
            return f"Appears incomplete: {expected}"
        return f"Could not verify: {expected}"
    if grade in ("E3", "E4"):
        return f"Verification failed: {expected}"
    if grade == "E2":
        return f"Observed implementation does not: {expected}"
    return f"{_WORDING[grade]}: {expected}"


def attach(
    finding: dict[str, Any],
    *,
    ok: bool | None,
    grade: EvidenceGrade,
    missing: bool = False,
) -> dict[str, Any]:
    result = finding.get("result")
    if result is None:
        if ok is None:
            result = "UNKNOWN"
        elif ok:
            result = "PASS"
        else:
            result = "FAIL"
    classification = classify(ok=ok, missing=missing)
    high = result == "FAIL" and grade in ("E3", "E4")
    finding["result"] = result
    finding["evidence_grade"] = grade
    finding["classification"] = classification
    finding["ladder"] = ladder_for(grade)
    finding["statement"] = statement(str(finding.get("expected") or ""), ok=ok, grade=grade)
    if result == "FAIL":
        finding["severity"] = "high" if high else "medium"
    elif result == "UNKNOWN":
        finding["severity"] = "info"
    return finding
