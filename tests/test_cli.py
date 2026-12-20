import json

import pytest

from headers_auditor import cli
from headers_auditor.auditor import AuditError
from headers_auditor.models import AuditResult, Finding, Severity


def _sample_result() -> AuditResult:
    return AuditResult(
        url="https://example.com",
        status_code=200,
        findings=[
            Finding(
                header="Content-Security-Policy",
                severity=Severity.HIGH,
                message="Security header is missing or empty.",
                recommendation="Configure a Content-Security-Policy.",
            )
        ],
    )


def test_cli_text_output_success(monkeypatch, capsys):
    monkeypatch.setattr(
        cli, "audit_url", lambda url, timeout, user_agent=None: _sample_result()
    )

    exit_code = cli.main(["https://example.com"])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "HTTP Security Headers Audit Report" in captured.out
    assert "[HIGH] Content-Security-Policy" in captured.out
    assert captured.err == ""


def test_cli_json_output_success(monkeypatch, capsys):
    monkeypatch.setattr(
        cli, "audit_url", lambda url, timeout, user_agent=None: _sample_result()
    )

    exit_code = cli.main(["https://example.com", "--json"])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert captured.err == ""

    parsed = json.loads(captured.out)
    assert parsed["url"] == "https://example.com"
    assert parsed["findings_count"] == 1
    assert parsed["findings"][0]["header"] == "Content-Security-Policy"


def test_cli_output_flag_saves_json_file(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(
        cli, "audit_url", lambda url, timeout, user_agent=None: _sample_result()
    )
    output_file = tmp_path / "reports" / "audit.json"

    exit_code = cli.main(["https://example.com", "-o", str(output_file)])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert output_file.exists()
    assert "JSON report saved to:" in captured.out

    saved = json.loads(output_file.read_text(encoding="utf-8"))
    assert saved["url"] == "https://example.com"
    assert saved["findings_count"] == 1


def test_cli_json_and_output_keeps_stdout_valid_json(
    monkeypatch,
    capsys,
    tmp_path,
):
    monkeypatch.setattr(
        cli, "audit_url", lambda url, timeout, user_agent=None: _sample_result()
    )
    output_file = tmp_path / "audit.json"

    exit_code = cli.main(
        ["https://example.com", "--json", "--output", str(output_file)]
    )
    captured = capsys.readouterr()

    assert exit_code == 0
    parsed = json.loads(captured.out)
    assert parsed["url"] == "https://example.com"
    assert "JSON report saved to:" in captured.err
    assert output_file.exists()


def test_cli_passes_custom_timeout(monkeypatch, capsys):
    captured_args = {}

    def fake_audit_url(url, timeout, user_agent=None):
        captured_args["url"] = url
        captured_args["timeout"] = timeout
        captured_args["user_agent"] = user_agent
        return _sample_result()

    monkeypatch.setattr(cli, "audit_url", fake_audit_url)

    exit_code = cli.main(["https://example.com", "--timeout", "5"])

    assert exit_code == 0
    assert captured_args == {
        "url": "https://example.com",
        "timeout": 5.0,
        "user_agent": None,
    }


def test_cli_passes_custom_user_agent(monkeypatch, capsys):
    captured_args = {}

    def fake_audit_url(url, timeout, user_agent=None):
        captured_args["url"] = url
        captured_args["user_agent"] = user_agent
        return _sample_result()

    monkeypatch.setattr(cli, "audit_url", fake_audit_url)

    exit_code = cli.main(["https://example.com", "-A", "CustomAgent/1.0"])

    assert exit_code == 0
    assert captured_args == {
        "url": "https://example.com",
        "user_agent": "CustomAgent/1.0",
    }


def test_cli_audit_error_returns_nonzero_and_writes_stderr(monkeypatch, capsys):
    def fake_audit_url(url, timeout, user_agent=None):
        raise AuditError("Connection failed")

    monkeypatch.setattr(cli, "audit_url", fake_audit_url)

    exit_code = cli.main(["https://example.com"])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert captured.out == ""
    assert "Error: Connection failed" in captured.err


def test_cli_invalid_timeout_exits_with_error(capsys):
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["https://example.com", "--timeout", "0"])

    captured = capsys.readouterr()
    assert exc_info.value.code == 2
    assert "--timeout must be greater than 0." in captured.err