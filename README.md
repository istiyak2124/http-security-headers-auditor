# HTTP Security Headers Auditor

A modular Python CLI tool that audits HTTP security headers for web applications, identifies missing or misconfigured protections, prioritizes findings by severity, and exports actionable text or JSON reports.

## Features

- Audits 6 core HTTP security headers with case-insensitive header parsing.
- Follows redirects and evaluates `Strict-Transport-Security` (HSTS) only on final HTTPS responses to avoid false positives.
- Recognizes CSP `frame-ancestors` as a modern clickjacking mitigation when `X-Frame-Options` is absent.
- Sorts findings automatically by severity (`HIGH` → `MEDIUM` → `LOW` → `INFO`) with remediation recommendations.
- Supports human-readable terminal output, pure JSON output (`--json`), and JSON file export (`-o` / `--output`).
- Handles invalid URLs, timeouts, and network failures gracefully with clean error messages and standard exit codes.
- Backed by 53 offline automated tests (`pytest`) using mocking (`monkeypatch`), output capture (`capsys`), and temporary paths (`tmp_path`).

## Security Headers Checked

| Header | Security Purpose | What Is Checked |
|---|---|---|
| `Strict-Transport-Security` | Enforces HTTPS connections | Presence, valid `max-age` directive (`> 0`), duplicate/non-numeric checks (HTTPS only) |
| `Content-Security-Policy` | Mitigates XSS and data injection | Presence, non-empty value, valid directive structure |
| `X-Content-Type-Options` | Prevents MIME-type sniffing | Must be set to `nosniff` |
| `X-Frame-Options` | Protects against clickjacking | `DENY` or `SAMEORIGIN` (or valid CSP `frame-ancestors`) |
| `Referrer-Policy` | Controls referrer data leakage | Presence and recognized safe policy values |
| `Permissions-Policy` | Restricts sensitive browser APIs | Presence and non-empty configuration |

## Installation

Clone the repository:

```bash
git clone [https://github.com/istiyak2124/http-security-headers-auditor.git](https://github.com/istiyak2124/http-security-headers-auditor.git)
cd http-security-headers-auditor