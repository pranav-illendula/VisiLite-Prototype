from __future__ import annotations

from urllib.parse import urlparse

from app.core.config import settings

DANGEROUS_SCHEMES = {"javascript", "file", "data", "vbscript", "about", "chrome", "blob"}


def _extract_host_port(url: str) -> tuple[bool, str, int | None, str]:
    if not isinstance(url, str) or not url.strip():
        return False, "", None, "Blocked empty or invalid URL"
    parsed = urlparse(url.strip())
    scheme = (parsed.scheme or "").lower()
    if scheme in DANGEROUS_SCHEMES:
        return False, "", None, f"Blocked dangerous protocol: {scheme}"
    if scheme not in {"http", "https"}:
        return False, "", None, f"Blocked unsupported protocol: {scheme or 'none'}"
    if parsed.username or parsed.password:
        return False, "", None, "Blocked URL containing embedded credentials"
    host = (parsed.hostname or "").lower()
    if not host:
        return False, "", None, f"Unknown or unauthorized domain blocked: {url}"
    try:
        port = parsed.port
    except ValueError:
        return False, host, None, "Blocked URL with invalid port"
    return True, host, port, ""


def _is_backend_api_target(host: str, port: int | None) -> bool:
    if port != settings.backend_port:
        return False
    local_hosts = {"localhost", "127.0.0.1", "::1", (settings.backend_host or "").strip().lower()}
    return host in local_hosts or host in settings.allowed_domain_list


def host_allowed(url: str) -> bool:
    ok, host, port, _ = _extract_host_port(url)
    if not ok:
        return False
    if _is_backend_api_target(host, port):
        return False
    if host in settings.allowed_domain_list:
        return True
    if settings.allow_external_navigation:
        return True
    return False


def assert_allowed(url: str) -> tuple[bool, str]:
    ok, host, port, err = _extract_host_port(url)
    if not ok:
        return False, err
    if _is_backend_api_target(host, port):
        return False, f"Blocked targeting backend API port: {settings.backend_port}"
    if not host_allowed(url):
        return False, f"Unknown or unauthorized domain blocked: {host or url}"
    return True, "Domain allowed"
