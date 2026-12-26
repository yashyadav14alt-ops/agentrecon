"""Scoring, grading and summary helpers for AgentRecon scan results."""

from __future__ import annotations

from typing import Any, Sequence

from .models import SEVERITIES, SEVERITY_RANK, Finding, ScanResult

# Penalty applied per finding, keyed by lower-case severity.
SEVERITY_WEIGHTS = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}

# Ordered from highest grade to lowest; each entry is (grade, minimum score).
GRADE_BANDS = (("A", 90), ("B", 75), ("C", 55), ("D", 35), ("F", 0))

_MAX_SCORE = 100
_MIN_SCORE = 0


def _normalize_severity(severity: Any) -> str:
    return str(severity or "").strip().lower()


def _weight_for(severity: Any) -> int:
    """Return the penalty weight for a severity; unknown severities weigh 0."""
    return SEVERITY_WEIGHTS.get(_normalize_severity(severity), 0)


def score_findings(findings: Sequence[Finding]) -> int:
    """Compute a 0..100 score: 100 minus the summed severity weights."""
    penalty = sum(_weight_for(finding.severity) for finding in findings)
    return max(_MIN_SCORE, min(_MAX_SCORE, 100 - penalty))


def grade_for(score: int) -> str:
    """Map a numeric score to a letter grade using GRADE_BANDS."""
    for grade, minimum in GRADE_BANDS:
        if score >= minimum:
            return grade
    return "F"


def _finding_sort_key(finding: Finding) -> tuple[int, str, str, str]:
    severity = _normalize_severity(finding.severity)
    rank = SEVERITY_RANK.get(severity, len(SEVERITIES))
    return (
        rank,
        finding.code or "",
        finding.server or "",
        finding.tool or "",
    )


def finalize(result: ScanResult) -> ScanResult:
    """Sort findings in place and set score/grade on the result.

    The findings list is sorted by (severity rank, code, server, tool) and the
    score/grade are recomputed from the findings as-is. SAFE to call repeatedly.
    """
    result.findings.sort(key=_finding_sort_key)
    result.score = score_findings(result.findings)
    result.grade = grade_for(result.score)
    return result


def summarize(result: ScanResult) -> dict[str, Any]:
    """Return the report summary counters for a ScanResult."""
    by_severity: dict[str, int] = {severity: 0 for severity in SEVERITIES}
    for finding in result.findings:
        severity = _normalize_severity(finding.severity)
        if severity in by_severity:
            by_severity[severity] += 1
    return {
        "servers": len(result.servers),
        "tools": len(result.tools),
        "files": len(result.files_scanned),
        "findings": len(result.findings),
        "by_severity": by_severity,
        "probed_servers": list(result.probed_servers),
    }
