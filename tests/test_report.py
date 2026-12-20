import json

from headers_auditor.models import AuditResult, Finding, Severity
from headers_auditor.report import (
    format_json_report,
    format_text_report,
    result_to_dict,
    save_json_report,
)


def test_format_text_report_no_findings():
    result = AuditResult(
        url="https://example.com",
        status_code=200,
        findings=[],
    )

    report = format_text_report(result)

    assert "URL: https://example.com" in report
    assert "Status Code: 200" in report
    assert "Findings: 0" in report
    assert "No security header issues found." in report


def test_format_text_report_sorts_by_severity():
    result = AuditResult(
        url="https://example.com",
        status_code=200,
        findings=[
            Finding("Permissions-Policy", Severity.LOW, "Low issue.", "Fix low."),
            Finding("Content-Security-Policy", Severity.HIGH, "High issue.", "Fix high."),
            Finding("X-Frame-Options", Severity.MEDIUM, "Medium issue.", "Fix medium."),
            Finding("Server", Severity.INFO, "Info note.", "Check info."),
        ],
    )

    report = format_text_report(result)

    high_pos = report.index("[HIGH] Content-Security-Policy")
    medium_pos = report.index("[MEDIUM] X-Frame-Options")
    low_pos = report.index("[LOW] Permissions-Policy")
    info_pos = report.index("[INFO] Server")

    assert high_pos < medium_pos < low_pos < info_pos
    assert "Issue: High issue." in report
    assert "Recommendation: Fix high." in report


def test_result_to_dict_structure():
    result = AuditResult(
        url="https://example.com",
        status_code=200,
        findings=[
            Finding("Permissions-Policy", Severity.LOW, "Missing.", "Add header."),
            Finding("Strict-Transport-Security", Severity.HIGH, "Missing.", "Add HSTS."),
        ],
    )

    data = result_to_dict(result)

    assert data == {
        "url": "https://example.com",
        "status_code": 200,
        "findings_count": 2,
        "findings": [
            {
                "header": "Strict-Transport-Security",
                "severity": "HIGH",
                "message": "Missing.",
                "recommendation": "Add HSTS.",
            },
            {
                "header": "Permissions-Policy",
                "severity": "LOW",
                "message": "Missing.",
                "recommendation": "Add header.",
            },
        ],
    }


def test_format_json_report_returns_valid_json():
    result = AuditResult(
        url="https://example.com",
        status_code=200,
        findings=[
            Finding("X-Content-Type-Options", Severity.MEDIUM, "Missing.", "Set nosniff."),
        ],
    )

    json_text = format_json_report(result)
    parsed = json.loads(json_text)

    assert parsed["url"] == "https://example.com"
    assert parsed["status_code"] == 200
    assert parsed["findings_count"] == 1
    assert parsed["findings"][0]["severity"] == "MEDIUM"


def test_save_json_report_creates_file_and_parent_dirs(tmp_path):
    result = AuditResult(
        url="https://example.com",
        status_code=200,
        findings=[
            Finding("Content-Security-Policy", Severity.HIGH, "Missing.", "Add CSP."),
        ],
    )
    output_file = tmp_path / "nested" / "audit_report.json"

    saved_path = save_json_report(result, output_file)

    assert saved_path == output_file
    assert output_file.exists()

    saved_data = json.loads(output_file.read_text(encoding="utf-8"))
    assert saved_data["url"] == "https://example.com"
    assert saved_data["findings_count"] == 1
    assert saved_data["findings"][0]["header"] == "Content-Security-Policy"

def test_format_text_report_includes_warning_for_non_2xx():
    result = AuditResult(
        url="https://example.com",
        status_code=406,
        findings=[],
    )

    output = format_text_report(result)

    assert "Warning: Server returned HTTP 406;" in output
    assert "error or WAF page" in output


def test_result_to_dict_includes_warning_for_non_2xx_and_omits_for_2xx():
    ok_result = AuditResult(url="https://example.com", status_code=200, findings=[])
    waf_result = AuditResult(url="https://example.com", status_code=403, findings=[])

    assert "warning" not in result_to_dict(ok_result)
    assert "Server returned HTTP 403;" in result_to_dict(waf_result)["warning"]