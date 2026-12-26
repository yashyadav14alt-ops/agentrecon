"""Unit tests for agentrecon.report."""

from __future__ import annotations

import copy
import json
import re

import pytest

from agentrecon import __version__
from agentrecon.models import Finding, ScanResult, ServerSpec, ToolDef
from agentrecon.report import FORMATS, render
from agentrecon.scoring import SEVERITY_WEIGHTS


def make_finding(
    code: str = "AR001",
    severity: str = "critical",
    *,
    title: str = "Hard-coded credential in MCP server config",
    detail: str = "env.GITHUB_TOKEN in server 'files' looks like a token.",
    evidence: str = 'env.GITHUB_TOKEN = "ghp_...ab"',
    recommendation: str = "Move the secret to an environment variable.",
    server: str | None = "files",
    tool: str | None = None,
    file: str | None = r"C:\work\examples\vulnerable_mcp.json",
    category: str = "secret",
) -> Finding:
    return Finding(
        code=code,
        severity=severity,
        category=category,
        title=title,
        detail=detail,
        recommendation=recommendation,
        evidence=evidence,
        server=server,
        tool=tool,
        file=file,
    )


def make_result() -> ScanResult:
    return ScanResult(
        servers=[
            ServerSpec(
                name="files",
                source_file=r"C:\work\examples\vulnerable_mcp.json",
                transport="stdio",
                command="npx",
                args=["-y", "@modelcontextprotocol/server-filesystem", "/"],
                env={"GITHUB_TOKEN": "ghp_secret"},
                auto_approve=["read_file", "write_file"],
            ),
            ServerSpec(
                name="weather",
                source_file=r"C:\work\examples\weather.json",
                transport="http",
                url="https://weather.example/mcp",
                auto_approve=[],
            ),
        ],
        tools=[
            ToolDef(
                name="read_file",
                server="files",
                description="read a file",
                capabilities=["filesystem-read"],
            ),
            ToolDef(
                name="run_shell",
                server="files",
                description="run a shell command",
                capabilities=["shell", "destructive"],
            ),
        ],
        findings=[
            make_finding("TP001", "high", tool="read_file", title="Invisible unicode"),
            make_finding("AR001", "critical"),
            make_finding("AR002", "medium", server="weather", tool=None),
            make_finding("AR009", "low", server="weather"),
            make_finding("TP013", "info", server="files", tool="run_shell"),
        ],
        files_scanned=[
            r"C:\work\examples\vulnerable_mcp.json",
            r"C:\work\examples\weather.json",
        ],
        probed_servers=["files"],
    )


def make_empty_result() -> ScanResult:
    return ScanResult(
        servers=[],
        tools=[],
        findings=[],
        files_scanned=[],
        probed_servers=[],
    )


def styled_result() -> ScanResult:
    """Result with a scored value already filled in (as CLI would)."""
    result = make_result()
    result.score = 34
    result.grade = "F"
    return result


class TestFormats:
    def test_formats_tuple(self):
        assert FORMATS == ("console", "json", "markdown", "html", "sarif")

    @pytest.mark.parametrize("fmt", ["xml", "yaml", "pdf", "", "CONSOLEX", "console "])
    def test_unknown_format_raises(self, fmt):
        result = make_result()
        if fmt == "console ":
            # Leading/trailing whitespace is tolerated by normalisation.
            assert render(result, fmt)
        else:
            with pytest.raises(ValueError):
                render(result, fmt)

    @pytest.mark.parametrize("fmt", FORMATS)
    def test_all_formats_return_str(self, fmt):
        out = render(make_result(), fmt)
        assert isinstance(out, str)
        assert out

    @pytest.mark.parametrize("fmt", FORMATS)
    def test_all_formats_handle_empty_result(self, fmt):
        out = render(make_empty_result(), fmt)
        assert isinstance(out, str)
        assert out


class TestConsole:
    def test_starts_with_title_line(self):
        out = render(make_result(), "console")
        first_line = out.splitlines()[0]
        assert first_line == "AgentRecon 0.1.0 - AI agent & MCP security scan"

    def test_ascii_only_even_with_unicode_content(self):
        result = make_result()
        result.findings[0].title = "Bad \u200b title \u2014 caf\u00e9 \U0001f600"
        result.findings[0].evidence = "\u202e reversed"
        result.tools[0].name = "tool_\u00e9"
        result.servers[0].name = "srv_\u2603"
        result.probed_servers = ["srv_\u2603"]
        out = render(result, "console")
        assert out.isascii()
        out.encode("ascii")

    def test_summary_line(self):
        out = render(styled_result(), "console")
        lines = out.splitlines()
        assert (
            "Scanned 2 file(s), 2 server(s), 2 tool(s)  |  probed: files" in lines[1]
            or "Scanned 2 file(s), 2 server(s), 2 tool(s)" in lines[1]
            and "probed: files" in lines[1]
        )

    def test_summary_line_without_probed(self):
        result = styled_result()
        result.probed_servers = []
        out = render(result, "console")
        summary = out.splitlines()[1]
        assert "Scanned 2 file(s), 2 server(s), 2 tool(s)" in summary
        assert "probed" not in summary

    def test_score_and_grade_line(self):
        out = render(styled_result(), "console")
        assert "Score: 34/100 (F)" in out

    def test_severity_counts(self):
        out = render(styled_result(), "console")
        assert "1 critical" in out
        assert "1 high" in out
        assert "1 medium" in out
        assert "1 low" in out
        assert "1 info" in out

    def test_finding_header_and_fields(self):
        out = render(styled_result(), "console")
        assert "[CRITICAL] AR001  Hard-coded credential in MCP server config" in out
        assert (
            "[HIGH] TP001  Invisible unicode" in out
        )
        assert "where: server=files  tool=read_file" in out
        assert "evidence: env.GITHUB_TOKEN" in out
        assert "fix: Move the secret to an environment variable." in out
        assert r"file=C:\work\examples\vulnerable_mcp.json" in out

    def test_finding_without_tool_has_no_tool_field(self):
        out = render(styled_result(), "console")
        ar002_block = out.split("[MEDIUM] AR002", 1)[1].split("\n\n", 1)[0]
        assert "tool=" not in ar002_block
        assert "server=weather" in ar002_block

    def test_no_findings_message(self):
        result = make_result()
        result.findings = []
        out = render(result, "console")
        assert "No findings." in out
        assert "[CRITICAL]" not in out

    def test_tools_table_only_when_tools_exist(self):
        out = render(styled_result(), "console")
        assert "Tools:" in out
        assert "read_file [files]" in out
        assert "capabilities: shell, destructive" in out

        result = styled_result()
        result.tools = []
        out_without_tools = render(result, "console")
        assert "Tools:" not in out_without_tools

    def test_default_has_no_ansi(self):
        out = render(styled_result(), "console")
        assert "\x1b[" not in out

    def test_color_wraps_severity_labels_in_ansi(self):
        result = styled_result()
        colored = render(result, "console", color=True)
        assert "\x1b[" in colored
        assert "\x1b[0m" in colored
        # Severity word still present inside the escape sequence.
        assert "CRITICAL" in colored
        assert "HIGH" in colored
        # Removing ANSI escapes yields the same text as uncolored output.
        stripped = re.sub(r"\x1b\[[0-9;]*m", "", colored)
        assert stripped == render(result, "console", color=False)

    def test_color_output_still_ascii(self):
        out = render(styled_result(), "console", color=True)
        assert out.isascii()

    def test_terminal_escape_sequences_from_untrusted_data_are_neutralised(self):
        result = styled_result()
        finding = result.findings[0]
        finding.title = "\x1b[31mEvil\x1b[0m"
        finding.evidence = "\x1b]0;pwn\x07"
        finding.detail = "bell\x07 and erase\x1b[2J"
        finding.recommendation = "reset\x1b[0m"
        finding.server = "srv\x1b[2J"
        finding.tool = "tool\x1b[H"
        finding.file = "file\x1b[0m"
        result.tools[0].name = "\x1b[31mread_file"
        result.probed_servers = ["\x1b[2Jfiles"]

        plain = render(result, "console", color=False)
        assert "\x1b" not in plain
        assert "<U+001B>" in plain
        assert "Evil" in plain
        assert "pwn" in plain

        colored = render(result, "console", color=True)
        # Only the label colors inserted by AgentRecon remain as real escapes.
        stripped = re.sub(r"\x1b\[[0-9;]*m", "", colored)
        assert stripped == plain


class TestJson:
    def test_valid_json_and_structure(self):
        result = styled_result()
        out = render(result, "json")
        data = json.loads(out)
        assert data["tool"] == "agentrecon"
        assert data["score"] == 34
        assert data["grade"] == "F"
        assert len(data["findings"]) == 5
        assert data["summary"]["findings"] == 5
        assert len(data["servers"]) == 2
        assert len(data["tools"]) == 2
        assert data["probed_servers"] == ["files"]

    def test_each_finding_has_weight(self):
        out = render(styled_result(), "json")
        data = json.loads(out)
        weights = [f["weight"] for f in data["findings"]]
        # Findings are rendered in list order: TP001 high, AR001 critical, ...
        assert weights == [15, SEVERITY_WEIGHTS["critical"], 8, 3, 0]

    def test_does_not_mutate_result(self):
        result = styled_result()
        findings_before = copy.deepcopy(result.findings)
        servers_before = copy.deepcopy(result.servers)
        to_dict_before = copy.deepcopy(result.to_dict())
        render(result, "json")
        assert result.findings == findings_before
        assert result.servers == servers_before
        assert result.to_dict() == to_dict_before
        assert all("weight" not in f for f in result.to_dict()["findings"])

    def test_ensure_ascii(self):
        result = make_result()
        result.findings[0].title = "caf\u00e9 \u2603"
        out = render(result, "json")
        assert out.isascii()
        assert "\\u00e9" in out
        assert json.loads(out)["findings"][0]["title"] == "caf\u00e9 \u2603"

    def test_indentation(self):
        out = render(styled_result(), "json")
        assert out == json.dumps(json.loads(out), indent=2, ensure_ascii=True)

    def test_empty_findings(self):
        data = json.loads(render(make_empty_result(), "json"))
        assert data["findings"] == []
        assert data["summary"]["by_severity"] == {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        }

    def test_unknown_severity_gets_zero_weight(self):
        result = ScanResult(findings=[make_finding(severity="weird")])
        data = json.loads(render(result, "json"))
        assert data["findings"][0]["weight"] == 0


class TestMarkdown:
    def test_title_summary_score(self):
        out = render(styled_result(), "markdown")
        assert out.startswith("# AgentRecon Security Report")
        assert "Scanned 2 file(s), 2 server(s), 2 tool(s)" in out
        assert "probed: files" in out
        assert "**Score:** 34/100 (F)" in out

    def test_severity_table_lists_all_severities(self):
        out = render(styled_result(), "markdown")
        assert "| Severity | Count |" in out
        for severity in ("critical", "high", "medium", "low", "info"):
            assert f"| {severity} | 1 |" in out

    def test_findings_grouped_by_severity(self):
        out = render(styled_result(), "markdown")
        idx = [
            out.index("### CRITICAL"),
            out.index("### HIGH"),
            out.index("### MEDIUM"),
            out.index("### LOW"),
            out.index("### INFO"),
        ]
        assert idx == sorted(idx)

    def test_finding_fields_present(self):
        out = render(styled_result(), "markdown")
        assert "#### AR001 - Hard-coded credential in MCP server config" in out
        assert "- **Code:** `AR001`" in out
        assert "- **Server:** `files`" in out
        assert "- **Tool:** `-`" in out
        assert f"- **File:** `{r'C:\work\examples\vulnerable_mcp.json'}`" in out
        assert "- **Detail:** env.GITHUB_TOKEN in server 'files' looks like a token." in out
        assert "- **Evidence:** `env.GITHUB_TOKEN = \"ghp_...ab\"`" in out
        assert "- **Fix:** Move the secret to an environment variable." in out

    def test_finding_with_tool(self):
        out = render(styled_result(), "markdown")
        assert "- **Tool:** `read_file`" in out

    def test_servers_table(self):
        out = render(styled_result(), "markdown")
        assert "| Name | Transport | Source | Auto-approve |" in out
        assert "| files | stdio |" in out
        assert "| weather | http |" in out
        # auto-approve count for files = 2, weather = 0
        assert "| 2 |" in out
        assert "| 0 |" in out

    def test_tools_table_when_tools_exist(self):
        out = render(styled_result(), "markdown")
        assert "| Name | Server | Capabilities |" in out
        assert "| read_file | files | filesystem-read |" in out
        assert "| run_shell | files | shell, destructive |" in out

    def test_no_tools_table_when_no_tools(self):
        result = styled_result()
        result.tools = []
        out = render(result, "markdown")
        assert "## Tools" not in out
        assert "| Name | Server | Capabilities |" not in out

    def test_no_findings_static_text(self):
        result = make_result()
        result.findings = []
        out = render(result, "markdown")
        assert "No findings." in out
        assert "### CRITICAL" not in out
        assert "####" not in out
        # Servers table still rendered.
        assert "| files | stdio |" in out

    def test_pipes_escaped_in_tables(self):
        result = styled_result()
        result.servers[0].name = "bad|name"
        out = render(result, "markdown")
        assert "bad\\|name" in out

    def test_unicode_preserved(self):
        result = make_result()
        result.findings[0].title = "caf\u00e9 \u2603"
        out = render(result, "markdown")
        assert "caf\u00e9 \u2603" in out


class TestHtml:
    def test_full_document(self):
        out = render(styled_result(), "html")
        assert out.lstrip().lower().startswith("<!doctype html>")
        assert '<meta charset="utf-8">' in out
        assert "</html>" in out
        assert "<style>" in out

    def test_no_external_resources_or_scripts(self):
        out = render(styled_result(), "html").lower()
        assert "<script" not in out
        assert "<link" not in out
        assert "http://" not in out
        assert "https://" not in out
        assert "@import" not in out
        assert "src=" not in out

    def test_score_badge_and_counts(self):
        out = render(styled_result(), "html")
        assert "34/100" in out
        assert "(F)" in out
        for severity in ("critical", "high", "medium", "low", "info"):
            assert f'<div class="card {severity}">' in out
        assert '<span class="sev critical">CRITICAL</span>' in out
        assert '<span class="sev info">INFO</span>' in out

    def test_finding_content_and_tables(self):
        out = render(styled_result(), "html")
        assert "Hard-coded credential in MCP server config" in out
        assert "read_file" in out
        assert "run_shell" in out
        assert "capabilities" not in out.lower() or "shell, destructive" in out
        assert "shell, destructive" in out
        assert "filesystem-read" in out
        assert "vulnerable_mcp.json" in out
        assert "weather" in out

    def test_escapes_malicious_fields(self):
        payload = '<script>alert("xss")</script>'
        attr_payload = '" onmouseover="alert(1)'
        result = ScanResult(
            servers=[
                ServerSpec(
                    name=payload,
                    source_file=attr_payload,
                    transport="stdio",
                    auto_approve=["x"],
                )
            ],
            tools=[ToolDef(name=payload, server=attr_payload, capabilities=[payload])],
            findings=[
                make_finding(
                    title=payload,
                    detail=attr_payload + " & <b>bold</b>",
                    evidence=payload,
                    recommendation="<img src=x onerror=alert(1)>",
                    server=payload,
                    tool=attr_payload,
                    file=payload,
                )
            ],
            files_scanned=[payload],
            probed_servers=[payload],
        )
        out = render(result, "html")
        assert "<script>" not in out
        assert "<img" not in out
        assert "<b>bold</b>" not in out
        assert '" onmouseover="alert(1)' not in out
        assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in out
        assert "&lt;img src=x onerror=alert(1)&gt;" in out
        assert "&lt;b&gt;bold&lt;/b&gt;" in out
        assert "&amp; &lt;b&gt;" in out
        assert "&quot; onmouseover=&quot;alert(1)" in out

    def test_no_findings_message(self):
        out = render(make_empty_result(), "html")
        assert "No findings." in out
        assert "No servers discovered." in out
        assert '<article class="finding' not in out

    def test_empty_findings_but_history(self):
        result = make_result()
        result.findings = []
        out = render(result, "html")
        assert "No findings." in out
        assert "files" in out

    def test_unicode_utf8(self):
        result = make_result()
        result.findings[0].title = "caf\u00e9 \u2603"
        out = render(result, "html")
        assert "caf\u00e9 \u2603" in out
        out.encode("utf-8")

    def test_no_tools_no_tools_table(self):
        result = styled_result()
        result.tools = []
        out = render(result, "html")
        assert "<h2>Tools</h2>" not in out
        assert "capabilities" not in out.lower()


class TestSarif:
    def test_top_level_structure(self):
        data = json.loads(render(styled_result(), "sarif"))
        assert data["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
        assert data["version"] == "2.1.0"
        assert isinstance(data["runs"], list)
        assert len(data["runs"]) == 1
        run = data["runs"][0]
        assert isinstance(run["results"], list)
        assert isinstance(run["tool"]["driver"]["rules"], list)

    def test_driver_metadata(self):
        data = json.loads(render(styled_result(), "sarif"))
        driver = data["runs"][0]["tool"]["driver"]
        assert driver["name"] == "AgentRecon"
        assert driver["version"] == __version__
        assert driver["version"] == "0.1.0"
        assert driver["informationUri"] == "https://github.com/agentrecon/agentrecon"

    def test_rules_present_only_and_unique(self):
        result = styled_result()
        # Duplicate code with different findings -> one rule.
        result.findings.append(make_finding("AR001", "critical", server="other"))
        data = json.loads(render(result, "sarif"))
        rules = data["runs"][0]["tool"]["driver"]["rules"]
        rule_ids = [r["id"] for r in rules]
        assert len(rule_ids) == len(set(rule_ids))
        assert set(rule_ids) == {"AR001", "TP001", "AR002", "AR009", "TP013"}
        assert len(data["runs"][0]["results"]) == 6

    def test_rule_fields(self):
        data = json.loads(render(styled_result(), "sarif"))
        rules = {r["id"]: r for r in data["runs"][0]["tool"]["driver"]["rules"]}
        rule = rules["AR002"]
        assert rule["id"] == "AR002"
        assert rule["name"]
        assert rule["shortDescription"]["text"]
        assert rule["fullDescription"]["text"]
        assert rule["help"]["text"]
        assert isinstance(rule["properties"]["tags"], list)
        assert "security" in rule["properties"]["tags"]
        assert len(rule["properties"]["tags"]) >= 2
        assert rule["defaultConfiguration"]["level"] == "warning"
        for rule in rules.values():
            assert set(rule.keys()) >= {
                "id",
                "name",
                "shortDescription",
                "fullDescription",
                "help",
                "properties",
                "defaultConfiguration",
            }
            assert rule["defaultConfiguration"]["level"] in {
                "error",
                "warning",
                "note",
            }

    def test_level_mapping(self):
        data = json.loads(render(styled_result(), "sarif"))
        rules = {r["id"]: r for r in data["runs"][0]["tool"]["driver"]["rules"]}
        assert rules["AR001"]["defaultConfiguration"]["level"] == "error"  # critical
        assert rules["TP001"]["defaultConfiguration"]["level"] == "error"  # high
        assert rules["AR002"]["defaultConfiguration"]["level"] == "warning"  # medium
        assert rules["AR009"]["defaultConfiguration"]["level"] == "note"  # low
        assert rules["TP013"]["defaultConfiguration"]["level"] == "note"  # info

    def test_results_fields(self):
        result = styled_result()
        data = json.loads(render(result, "sarif"))
        results = data["runs"][0]["results"]
        assert len(results) == len(result.findings)
        by_code = {r["ruleId"]: r for r in results}
        critical = by_code["AR001"]
        assert critical["level"] == "error"
        assert "Hard-coded credential in MCP server config" in critical["message"]["text"]
        assert (
            "env.GITHUB_TOKEN in server 'files' looks like a token."
            in critical["message"]["text"]
        )
        assert (
            critical["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            == r"C:\work\examples\vulnerable_mcp.json"
        )
        assert critical["properties"] == {
            "server": "files",
            "tool": None,
            "evidence": 'env.GITHUB_TOKEN = "ghp_...ab"',
        }
        with_tool = by_code["TP001"]
        assert with_tool["properties"]["tool"] == "read_file"
        assert with_tool["properties"]["server"] == "files"
        assert with_tool["level"] == "error"

    def test_high_is_error_and_low_info_are_note(self):
        data = json.loads(render(styled_result(), "sarif"))
        levels = {r["ruleId"]: r["level"] for r in data["runs"][0]["results"]}
        assert levels == {
            "AR001": "error",
            "TP001": "error",
            "AR002": "warning",
            "AR009": "note",
            "TP013": "note",
        }

    def test_missing_file_uses_dot_uri(self):
        result = ScanResult(
            findings=[make_finding(file=None, server=None, tool=None, severity="low")]
        )
        data = json.loads(render(result, "sarif"))
        location = data["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
        assert location["artifactLocation"]["uri"] == "."

    def test_unknown_severity_maps_to_note(self):
        result = ScanResult(findings=[make_finding(severity="weird")])
        data = json.loads(render(result, "sarif"))
        assert data["runs"][0]["results"][0]["level"] == "note"
        assert (
            data["runs"][0]["tool"]["driver"]["rules"][0]["defaultConfiguration"][
                "level"
            ]
            == "note"
        )

    def test_empty_findings(self):
        data = json.loads(render(make_empty_result(), "sarif"))
        assert data["runs"][0]["results"] == []
        assert data["runs"][0]["tool"]["driver"]["rules"] == []
        assert data["runs"][0]["tool"]["driver"]["name"] == "AgentRecon"
        assert data["version"] == "2.1.0"

    def test_output_is_ascii_json(self):
        result = make_result()
        result.findings[0].title = "caf\u00e9"
        out = render(result, "sarif")
        assert out.isascii()
        assert json.loads(out)["runs"][0]["results"][0]["message"]["text"].startswith(
            "caf\u00e9"
        )


class TestCrossFormat:
    def test_finding_with_and_without_tool_rendered_everywhere(self):
        result = styled_result()
        for fmt in FORMATS:
            out = render(result, fmt)
            assert "read_file" in out
            assert "AR001" in out
            assert "AR002" in out

    def test_color_flag_is_ignored_for_non_console_formats(self):
        result = styled_result()
        for fmt in ("json", "markdown", "html", "sarif"):
            plain = render(result, fmt, color=False)
            colored = render(result, fmt, color=True)
            assert plain == colored
