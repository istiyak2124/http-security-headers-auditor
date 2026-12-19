import json
from pathlib import Path

from headers_auditor.models import AuditResult, Finding, Severity

_SEVERITY_ORDER = {
    Severity.HIGH: 0,
    Severity.MEDIUM: 1,
    Severity.LOW: 2,
    Severity.INFO: 3,
}


def _sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda finding: _SEVERITY_ORDER[finding.severity],
    )


def format_text_report(result: AuditResult) -> str:
    lines = [
        "HTTP Security Headers Audit Report",
        "==================================",
        f"URL: {result.url}",
        f"Status Code: {result.status_code}",
        f"Findings: {len(result.findings)}",
        "",
    ]

    if not result.findings:
        lines.append("No security header issues found.")
        return "\n".join(lines)

    for index, finding in enumerate(_sort_findings(result.findings), start=1):
        lines.extend(
            [
                f"{index}. [{finding.severity.value}] {finding.header}",
                f"   Issue: {finding.message}",
                f"   Recommendation: {finding.recommendation}",
                "",
            ]
        )

    return "\n".join(lines).rstrip()


def result_to_dict(result: AuditResult) -> dict[str, object]:
    sorted_findings = _sort_findings(result.findings)
    return {
        "url": result.url,
        "status_code": result.status_code,
        "findings_count": len(sorted_findings),
        "findings": [
            {
                "header": finding.header,
                "severity": finding.severity.value,
                "message": finding.message,
                "recommendation": finding.recommendation,
            }
            for finding in sorted_findings
        ],
    }


def format_json_report(result: AuditResult) -> str:
    return json.dumps(result_to_dict(result), indent=2)


def save_json_report(
    result: AuditResult,
    output_path: str | Path,
) -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(format_json_report(result) + "\n", encoding="utf-8")
    return path