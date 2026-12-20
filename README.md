# HTTP Security Headers Auditor

A modular Python CLI tool that audits HTTP security headers for web applications, identifies missing or misconfigured protections, prioritizes findings by severity, and exports actionable text or JSON reports.

## Features

- Audits 6 core HTTP security headers with case-insensitive header parsing.
- Follows redirects and evaluates `Strict-Transport-Security` (HSTS) only on final HTTPS responses to avoid false positives.
- Recognizes CSP `frame-ancestors` as a modern clickjacking mitigation when `X-Frame-Options` is absent.
- Sends realistic default browser headers to reduce basic WAF/ModSecurity false blocks, with optional custom User-Agent support (`-A` / `--user-agent`).
- Flags non-2xx responses (such as `403`, `406`, or `5xx`) with a warning in both text and JSON reports so error/WAF page headers are not mistaken for normal application responses.
- Sorts findings automatically by severity (`HIGH` → `MEDIUM` → `LOW` → `INFO`) with remediation recommendations.
- Supports human-readable terminal output, pure JSON output (`--json`), and JSON file export (`-o` / `--output`).
- Handles invalid URLs, timeouts, and network failures gracefully with clean error messages and standard exit codes.
- Backed by 58 offline automated tests (`pytest`) using mocking (`monkeypatch`), output capture (`capsys`), and temporary paths (`tmp_path`).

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

Clone the repository and install the tool inside your active Python virtual environment (**Python 3.11+**):

### Windows (PowerShell)

```powershell
git clone https://github.com/istiyak2124/http-security-headers-auditor.git
cd http-security-headers-auditor
python -m pip install .
```

### Linux (Bash / Zsh)

```bash
git clone https://github.com/istiyak2124/http-security-headers-auditor.git
cd http-security-headers-auditor
python3 -m pip install .
```

### Developer Installation (for Running Tests)

- **Windows:** `python -m pip install -e ".[dev]"`
- **Linux:** `python3 -m pip install -e ".[dev]"`

## Usage

The `headers-auditor` command works identically on both Windows and Linux:

**1. Run a standard text audit:**

```bash
headers-auditor https://example.com
```

**2. Print the report as JSON:**

```bash
headers-auditor https://example.com --json
```

**3. Save the report to a JSON file** (missing parent folders are created automatically):

```bash
headers-auditor https://example.com -o reports/example_audit.json
```

**4. Set a custom request timeout (in seconds):**

```bash
headers-auditor https://example.com -t 5
```

**5. Send a custom `User-Agent` header:**

```bash
headers-auditor https://example.com -A "CustomScanner/1.0"
```

**6. View all CLI options:**

```bash
headers-auditor --help
```

## Sample Output

```text
HTTP Security Headers Audit Report
==================================
URL: https://example.com/
Status Code: 200
Findings: 6

1. [HIGH] Strict-Transport-Security
   Issue: Security header is missing or empty.
   Recommendation: Configure Strict-Transport-Security with an appropriate max-age directive on HTTPS responses.

2. [HIGH] Content-Security-Policy
   Issue: Security header is missing or empty.
   Recommendation: Configure a Content-Security-Policy that restricts resource sources appropriately.

3. [MEDIUM] X-Content-Type-Options
   Issue: Security header is missing.
   Recommendation: Set X-Content-Type-Options to nosniff.

4. [MEDIUM] X-Frame-Options
   Issue: Security header is missing.
   Recommendation: Set X-Frame-Options to DENY or SAMEORIGIN, or configure an appropriate CSP frame-ancestors directive.

5. [MEDIUM] Referrer-Policy
   Issue: Security header is missing or empty.
   Recommendation: Configure Referrer-Policy with an appropriate value, such as strict-origin-when-cross-origin.

6. [LOW] Permissions-Policy
   Issue: Security header is missing or empty.
   Recommendation: Configure Permissions-Policy to restrict browser features that the website does not need.
```

## Running Tests

Run the full offline test suite (after developer installation):

- **Windows:** `python -m pytest -v`
- **Linux:** `python3 -m pytest -v`

## Project Structure

```text
http-security-headers-auditor/
├── pyproject.toml
├── README.md
├── LICENSE
├── src/
│   └── headers_auditor/
│       ├── __init__.py     # Package metadata and public exports
│       ├── models.py       # Finding, Severity, and AuditResult data models
│       ├── checks.py       # Security header validation logic
│       ├── auditor.py      # HTTP request engine and audit orchestration
│       ├── report.py       # Severity-sorted text and JSON report formatting/export
│       └── cli.py          # Command-line interface (argparse)
└── tests/
    ├── test_checks.py      # Unit tests for header validation rules
    ├── test_auditor.py     # Mocked HTTP engine and error-handling tests
    ├── test_report.py      # Text, JSON, and file export tests
    └── test_cli.py         # CLI flags, exit codes, and stream tests
```

## Technology Stack

- **Language:** Python 3.11+ (tested on Python 3.12)
- **HTTP Client:** `requests`
- **CLI Parsing:** `argparse` (standard library)
- **Testing:** `pytest`
- **Packaging:** `pyproject.toml` (`src/` layout)

## Disclaimer

This tool is intended for educational purposes and authorized security assessments only. Always ensure you have permission before auditing external web applications.

## License

This project is licensed under the MIT License. See the `LICENSE` file for details.