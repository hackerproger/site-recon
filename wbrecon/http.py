"""Tiny stdlib-only HTTP client used by the recon checks."""

from __future__ import annotations

import http.client
import ssl
import time
from urllib.parse import urljoin, urlsplit

USER_AGENT = "wb-recon/1.0 (authorized security testing)"
DEFAULT_TIMEOUT = 15
DEFAULT_MAX_BODY = 128 * 1024


class HttpResult:
    __slots__ = ("url", "method", "status", "headers", "body", "elapsed", "chain")

    def __init__(self, url, method, status, headers, body, elapsed, chain):
        self.url = url
        self.method = method
        self.status = status
        self.headers = headers  # lower-case name -> list of values
        self.body = body  # bytes
        self.elapsed = elapsed
        self.chain = chain  # list of dicts, one per hop

    def header(self, name, default=None):
        values = self.headers.get(name.lower())
        return values[0] if values else default

    def all_headers(self, name):
        return list(self.headers.get(name.lower(), []))

    def text(self, limit=8000):
        return self.body[:limit].decode("utf-8", "replace")

    def __repr__(self):
        return f"<HttpResult {self.method} {self.url} -> {self.status}>"


def _connection(scheme, host, port, timeout, verify=True):
    if scheme == "https":
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
    return http.client.HTTPConnection(host, port, timeout=timeout)


def fetch(
    url,
    method="GET",
    headers=None,
    timeout=DEFAULT_TIMEOUT,
    follow=False,
    max_redirects=5,
    max_body=DEFAULT_MAX_BODY,
    verify=True,
    body=None,
):
    """Perform one request (optionally following redirects) and return HttpResult."""
    chain = []
    current = url
    result = None

    for _ in range(max_redirects + 1):
        parts = urlsplit(current)
        scheme = (parts.scheme or "https").lower()
        host = parts.hostname
        if not host:
            raise ValueError(f"bad url: {current}")
        port = parts.port or (443 if scheme == "https" else 80)
        path = parts.path or "/"
        if parts.query:
            path = f"{path}?{parts.query}"

        request_headers = {
            "User-Agent": USER_AGENT,
            "Accept": "*/*",
            "Accept-Encoding": "identity",
            "Connection": "close",
        }
        if headers:
            request_headers.update(headers)

        conn = _connection(scheme, host, port, timeout, verify)
        started = time.time()
        try:
            conn.request(method, path, body=body, headers=request_headers)
            resp = conn.getresponse()
            raw = resp.read(max_body)
            status = resp.status
            reason = resp.reason
            collected = {}
            for name, value in resp.getheaders():
                collected.setdefault(name.lower(), []).append(value)
        finally:
            conn.close()
        elapsed = time.time() - started

        location = collected.get("location", [None])[0]
        chain.append(
            {
                "url": current,
                "status": status,
                "reason": reason,
                "location": location,
                "elapsed": round(elapsed, 3),
            }
        )
        result = HttpResult(current, method, status, collected, raw, elapsed, chain)

        if follow and status in (301, 302, 303, 307, 308) and location:
            current = urljoin(current, location)
            continue
        break

    return result
