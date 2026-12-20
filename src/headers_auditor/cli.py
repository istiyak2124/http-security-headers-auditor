import argparse
import sys
from collections.abc import Sequence

from headers_auditor.auditor import AuditError, DEFAULT_TIMEOUT, audit_url
from headers_auditor.report import (
    format_json_report,
    format_text_report,
    save_json_report,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="headers-auditor",
        description=(
            "Audit HTTP security headers for a target website and "
            "report missing or misconfigured headers."
        ),
    )
    parser.add_argument(
        "url",
        help="Target URL to audit (must start with http:// or https://).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the audit report in JSON format.",
    )
    parser.add_argument(
        "-o",
        "--output",
        metavar="PATH",
        help="Save the audit report as a JSON file at PATH.",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"HTTP request timeout in seconds (default: {DEFAULT_TIMEOUT}).",
    )
    parser.add_argument(
        "-A",
        "--user-agent",
        metavar="STRING",
        help="Custom User-Agent header to send with the HTTP request.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.timeout <= 0:
        parser.error("--timeout must be greater than 0.")

    try:
        result = audit_url(
            args.url,
            timeout=args.timeout,
            user_agent=args.user_agent,
        )
    except AuditError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(format_json_report(result))
    else:
        print(format_text_report(result))

    if args.output:
        try:
            saved_path = save_json_report(result, args.output)
        except OSError as exc:
            print(f"Error saving report: {exc}", file=sys.stderr)
            return 1

        stream = sys.stderr if args.json else sys.stdout
        print(f"\nJSON report saved to: {saved_path}", file=stream)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())