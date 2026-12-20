from urllib.parse import urlparse

import requests

from headers_auditor.checks import (
    check_csp,
    check_hsts,
    check_permissions_policy,
    check_referrer_policy,
    check_x_content_type_options,
    check_x_frame_options,
)
from headers_auditor.models import AuditResult, Finding

DEFAULT_TIMEOUT = 10.0
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)
DEFAULT_HEADERS = {
    "User-Agent": DEFAULT_USER_AGENT,
    "Accept": (
        "text/html,application/xhtml+xml,"
        "application/xml;q=0.9,*/*;q=0.8"
    ),
    "Accept-Language": "en-US,en;q=0.9",
}


class AuditError(Exception):
    """Raised when an HTTP audit cannot be completed."""


def _fetch_response(
    url: str,
    timeout: float = DEFAULT_TIMEOUT,
    user_agent: str | None = None,
) -> requests.Response:
    parsed = urlparse(url)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        raise AuditError(
            f"Invalid URL: '{url}'. Must start with http:// or https://."
        )

    request_headers = dict(DEFAULT_HEADERS)
    if user_agent:
        request_headers["User-Agent"] = user_agent

    try:
        return requests.get(
            url,
            timeout=timeout,
            allow_redirects=True,
            headers=request_headers,
        )
    except requests.exceptions.Timeout as exc:
        raise AuditError(
            f"Request timed out after {timeout}s for '{url}'."
        ) from exc
    except requests.exceptions.RequestException as exc:
        raise AuditError(
            f"Failed to fetch '{url}': {exc}"
        ) from exc


def audit_url(
    url: str,
    timeout: float = DEFAULT_TIMEOUT,
    user_agent: str | None = None,
) -> AuditResult:
    response = _fetch_response(
        url,
        timeout=timeout,
        user_agent=user_agent,
    )
    headers = dict(response.headers)
    final_url = response.url

    findings: list[Finding] = []
    findings.extend(check_x_content_type_options(headers))
    findings.extend(check_x_frame_options(headers))

    if urlparse(final_url).scheme.lower() == "https":
        findings.extend(check_hsts(headers))

    findings.extend(check_csp(headers))
    findings.extend(check_referrer_policy(headers))
    findings.extend(check_permissions_policy(headers))

    return AuditResult(
        url=final_url,
        status_code=response.status_code,
        findings=findings,
    )