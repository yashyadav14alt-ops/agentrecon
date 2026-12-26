"""Unit tests for agentrecon.scoring."""

from __future__ import annotations

import copy

from agentrecon.models import Finding, ScanResult, ServerSpec, ToolDef
from agentrecon.scoring import (
    GRADE_BANDS,
    SEVERITY_WEIGHTS,
    finalize,
    grade_for,
    score_findings,
    summarize,
)


def make_finding(
    code: str = "AR001",
    severity: str = "critical",
    *,
    title: str = "Title",
    server: str | None = "files",
    tool: str | None = None,
    file: str | None = "config.json",
) -> Finding:
    return Finding(
        code=code,
        severity=severity,
        category="test",
        title=title,
        detail="detail",
        recommendation="fix it",
        evidence="evidence",
        server=server,
        tool=tool,
        file=file,
    )


def make_result() -> ScanResult:
    return ScanResult(
        servers=[
            ServerSpec(name="files", source_file="a.json", transport="stdio"),
            ServerSpec(name="web", source_file="b.json", transport="http"),
        ],
        tools=[
            ToolDef(name="read_file", server="files", capabilities=["filesystem-read"]),
            ToolDef(name="exec", server="files", capabilities=["shell"]),
        ],
        findings=[
            make_finding("AR002", "high", tool="read_file"),
            make_finding("AR001", "critical"),
            make_finding("TP001", "medium", server="web", tool="exec"),
        ],
        files_scanned=["a.json", "b.json"],
        probed_servers=["files"],
    )


class TestConstants:
    def test_severity_weights_exact(self):
        assert SEVERITY_WEIGHTS == {
            "critical": 25,
            "high": 15,
            "medium": 8,
            "low": 3,
            "info": 0,
        }

    def test_grade_bands_exact(self):
        assert GRADE_BANDS == (("A", 90), ("B", 75), ("C", 55), ("D", 35), ("F", 0))


class TestScoreFindings:
    def test_no_findings_is_100(self):
        assert score_findings([]) == 100

    def test_single_weights(self):
        assert score_findings([make_finding(severity="critical")]) == 75
        assert score_findings([make_finding(severity="high")]) == 85
        assert score_findings([make_finding(severity="medium")]) == 92
        assert score_findings([make_finding(severity="low")]) == 97
        assert score_findings([make_finding(severity="info")]) == 100

    def test_combined_weights(self):
        findings = [
            make_finding(severity="critical"),
            make_finding(severity="high"),
            make_finding(severity="medium"),
            make_finding(severity="low"),
            make_finding(severity="info"),
        ]
        # 100 - (25 + 15 + 8 + 3 + 0) = 49
        assert score_findings(findings) == 49

    def test_clamped_at_zero(self):
        findings = [make_finding(severity="critical") for _ in range(10)]
        assert score_findings(findings) == 0

    def test_exact_zero(self):
        findings = [make_finding(severity="critical") for _ in range(4)]
        assert score_findings(findings) == 0

    def test_unknown_severity_weighs_zero(self):
        assert score_findings([make_finding(severity="bogus")]) == 100

    def test_case_insensitive_severity(self):
        assert score_findings([make_finding(severity="CRITICAL")]) == 75

    def test_does_not_mutate_findings(self):
        findings = [make_finding(severity="critical"), make_finding(severity="low")]
        snapshot = [copy.deepcopy(f) for f in findings]
        score_findings(findings)
        assert findings == snapshot


class TestGradeFor:
    def test_grade_boundaries(self):
        cases = [
            (100, "A"),
            (90, "A"),
            (89, "B"),
            (75, "B"),
            (74, "C"),
            (55, "C"),
            (54, "D"),
            (35, "D"),
            (34, "F"),
            (1, "F"),
            (0, "F"),
            (-10, "F"),
        ]
        for score, expected in cases:
            assert grade_for(score) == expected, score


class TestFinalize:
    def test_sorts_by_severity_rank_then_fields(self):
        result = ScanResult(
            findings=[
                make_finding("AR009", "low", server="s", tool="t"),
                make_finding("AR003", "high", server="b"),
                make_finding("AR002", "high", server="b"),
                make_finding("AR001", "critical", server="z"),
                make_finding("AR001", "critical", server="a", tool="zeta"),
                make_finding("AR001", "critical", server="a", tool="alpha"),
                make_finding("TP010", "medium", server="a", tool="z"),
                make_finding("TP001", "medium", server="a", tool="a"),
                make_finding("X001", "info"),
            ]
        )
        returned = finalize(result)
        assert returned is result
        codes = [(f.severity, f.code, f.server, f.tool) for f in result.findings]
        assert codes == [
            ("critical", "AR001", "a", "alpha"),
            ("critical", "AR001", "a", "zeta"),
            ("critical", "AR001", "z", None),
            ("high", "AR002", "b", None),
            ("high", "AR003", "b", None),
            ("medium", "TP001", "a", "a"),
            ("medium", "TP010", "a", "z"),
            ("low", "AR009", "s", "t"),
            ("info", "X001", "files", None),
        ]

    def test_sets_score_and_grade(self):
        result = ScanResult(
            findings=[
                make_finding(severity="critical"),  # 25
                make_finding(severity="high"),  # 15
                make_finding(severity="high"),  # 15
            ]
        )
        finalize(result)
        # 100 - 55 = 45 -> D (>=35)
        assert result.score == 45
        assert result.grade == "D"

    def test_finalize_clean_result(self):
        result = ScanResult()
        finalize(result)
        assert result.score == 100
        assert result.grade == "A"
        assert result.findings == []

    def test_finalize_preserves_list_identity_and_count(self):
        result = make_result()
        original_list = result.findings
        count = len(result.findings)
        finalize(result)
        assert result.findings is original_list
        assert len(result.findings) == count

    def test_finalize_is_idempotent(self):
        result = make_result()
        finalize(result)
        first = [(f.code, f.severity, f.server, f.tool) for f in result.findings]
        score, grade = result.score, result.grade
        finalize(result)
        second = [(f.code, f.severity, f.server, f.tool) for f in result.findings]
        assert first == second
        assert (result.score, result.grade) == (score, grade)

    def test_finalize_does_not_change_finding_contents(self):
        result = make_result()
        before = {id(f): copy.deepcopy(f) for f in result.findings}
        finalize(result)
        for finding in result.findings:
            assert finding == before[id(finding)]


class TestSummarize:
    def test_summary_structure(self):
        result = make_result()
        summary = summarize(result)
        assert set(summary.keys()) == {
            "servers",
            "tools",
            "files",
            "findings",
            "by_severity",
            "probed_servers",
        }
        assert summary["servers"] == 2
        assert summary["tools"] == 2
        assert summary["files"] == 2
        assert summary["findings"] == 3
        assert summary["probed_servers"] == ["files"]
        assert summary["by_severity"] == {
            "critical": 1,
            "high": 1,
            "medium": 1,
            "low": 0,
            "info": 0,
        }

    def test_by_severity_always_has_all_five(self):
        summary = summarize(ScanResult())
        assert summary["by_severity"] == {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        }

    def test_unknown_and_uppercase_severities(self):
        result = ScanResult(
            findings=[
                make_finding(severity="CRITICAL"),
                make_finding(severity="info"),
                make_finding(severity="weird"),
            ]
        )
        summary = summarize(result)
        assert summary["findings"] == 3
        assert summary["by_severity"]["critical"] == 1
        assert summary["by_severity"]["info"] == 1
        assert sum(summary["by_severity"].values()) == 2

    def test_probed_servers_is_a_copy(self):
        result = make_result()
        summary = summarize(result)
        summary["probed_servers"].append("mutated")
        assert result.probed_servers == ["files"]
        # Also mutating result later does not affect the earlier summary snapshot.
        result.probed_servers.append("later")
        assert "later" not in summary["probed_servers"]

    def test_summary_reflects_finalize_ordering(self):
        result = make_result()
        finalize(result)
        summary = summarize(result)
        assert summary["findings"] == 3
        assert summary["by_severity"] == {
            "critical": 1,
            "high": 1,
            "medium": 1,
            "low": 0,
            "info": 0,
        }
