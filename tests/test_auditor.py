import pytest
import requests

from headers_auditor.auditor import AuditError, DEFAULT_HEADERS, audit_url
from headers_auditor.models import AuditResult


class FakeResponse:
    def __init__(
        self,
        url: str,
        status_code: int = 200,
        headers: dict[str, str] | None = None,
    ):
        self.url = url
        self.status_code = status_code
        self.headers = headers or {}


def test_audit_url_https_all_headers_valid(monkeypatch):
    valid_headers = {
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "geolocation=()",
    }

    def fake_get(url, timeout, allow_redirects, headers):
        return FakeResponse(
            url="https://example.com",
            status_code=200,
            headers=valid_headers,
        )

    monkeypatch.setattr(requests, "get", fake_get)

    result = audit_url("https://example.com")

    assert isinstance(result, AuditResult)
    assert result.url == "https://example.com"
    assert result.status_code == 200
    assert result.findings == []


def test_audit_url_https_missing_all_headers(monkeypatch):
    def fake_get(url, timeout, allow_redirects, headers):
        return FakeResponse(
            url="https://example.com",
            status_code=200,
            headers={},
        )

    monkeypatch.setattr(requests, "get", fake_get)

    result = audit_url("https://example.com")
    finding_headers = {f.header for f in result.findings}

    assert len(result.findings) == 6
    assert finding_headers == {
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "Referrer-Policy",
        "Permissions-Policy",
    }


def test_audit_url_http_skips_hsts(monkeypatch):
    def fake_get(url, timeout, allow_redirects, headers):
        return FakeResponse(
            url="http://example.com",
            status_code=200,
            headers={},
        )

    monkeypatch.setattr(requests, "get", fake_get)

    result = audit_url("http://example.com")
    finding_headers = {f.header for f in result.findings}

    assert len(result.findings) == 5
    assert "Strict-Transport-Security" not in finding_headers


def test_audit_url_uses_final_redirected_url(monkeypatch):
    captured = {}

    def fake_get(url, timeout, allow_redirects, headers):
        captured["url"] = url
        captured["timeout"] = timeout
        captured["allow_redirects"] = allow_redirects
        captured["headers"] = headers
        return FakeResponse(
            url="https://example.com/home",
            status_code=200,
            headers={},
        )

    monkeypatch.setattr(requests, "get", fake_get)

    result = audit_url("http://example.com", timeout=5.0)
    finding_headers = {f.header for f in result.findings}

    assert captured["url"] == "http://example.com"
    assert captured["timeout"] == 5.0
    assert captured["allow_redirects"] is True
    assert captured["headers"] == DEFAULT_HEADERS
    assert result.url == "https://example.com/home"
    assert "Strict-Transport-Security" in finding_headers


def test_audit_url_sends_default_headers(monkeypatch):
    captured = {}

    def fake_get(url, timeout, allow_redirects, headers):
        captured["headers"] = headers
        return FakeResponse(url="https://example.com", status_code=200, headers={})

    monkeypatch.setattr(requests, "get", fake_get)

    audit_url("https://example.com")

    assert captured["headers"] == DEFAULT_HEADERS


def test_audit_url_custom_user_agent_overrides_default(monkeypatch):
    captured = {}

    def fake_get(url, timeout, allow_redirects, headers):
        captured["headers"] = headers
        return FakeResponse(url="https://example.com", status_code=200, headers={})

    monkeypatch.setattr(requests, "get", fake_get)

    audit_url("https://example.com", user_agent="CustomScanner/1.0")

    assert captured["headers"]["User-Agent"] == "CustomScanner/1.0"
    assert captured["headers"]["Accept"] == DEFAULT_HEADERS["Accept"]


@pytest.mark.parametrize(
    "bad_url",
    [
        "example.com",
        "ftp://example.com",
        "https://",
        "",
    ],
)
def test_audit_url_invalid_url_raises_audit_error(bad_url):
    with pytest.raises(AuditError, match="Invalid URL"):
        audit_url(bad_url)


def test_audit_url_timeout_raises_audit_error(monkeypatch):
    def fake_get(url, timeout, allow_redirects, headers):
        raise requests.exceptions.Timeout("connection timed out")

    monkeypatch.setattr(requests, "get", fake_get)

    with pytest.raises(AuditError, match="timed out"):
        audit_url("https://example.com", timeout=3.0)


def test_audit_url_connection_error_raises_audit_error(monkeypatch):
    def fake_get(url, timeout, allow_redirects, headers):
        raise requests.exceptions.ConnectionError("DNS lookup failed")

    monkeypatch.setattr(requests, "get", fake_get)

    with pytest.raises(AuditError, match="Failed to fetch"):
        audit_url("https://example.com")