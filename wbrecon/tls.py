"""TLS probing: supported protocol versions and certificate details."""

from __future__ import annotations

import socket
import ssl

VERSIONS = [
    ("TLSv1.0", ssl.TLSVersion.TLSv1),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
    ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
    ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
]


def _context(version):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = version
    ctx.maximum_version = version
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    return ctx


def probe_versions(host, port=443, timeout=8):
    """Return {version_name: {supported, cipher, negotiated, error}}."""
    out = {}
    for name, version in VERSIONS:
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with _context(version).wrap_socket(sock, server_hostname=host) as tls:
                    out[name] = {
                        "supported": True,
                        "cipher": tls.cipher()[0],
                        "negotiated": tls.version(),
                    }
        except Exception as exc:  # noqa: BLE001 - any handshake failure means "not supported"
            out[name] = {"supported": False, "error": f"{type(exc).__name__}: {exc}"}
    return out


def _flatten(name_tuples):
    parts = []
    for rdn in name_tuples or []:
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


def _unverified_cert(host, port, timeout):
    """Parse the DER certificate when the chain itself is not trusted."""
    ctx = ssl._create_unverified_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
    except OSError:
        return None
    if not der:
        return None
    try:
        from cryptography import x509
    except ImportError:
        return None
    try:
        cert = x509.load_der_x509_certificate(der)
    except Exception:  # noqa: BLE001
        return None
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        san = [str(value) for value in ext.value]
    except Exception:  # noqa: BLE001
        san = []
    return {
        "subject": [[["commonName", cert.subject.rfc4514_string()]]],
        "issuer": [[["commonName", cert.issuer.rfc4514_string()]]],
        "notBefore": cert.not_valid_before.strftime("%b %d %H:%M:%S %Y GMT"),
        "notAfter": cert.not_valid_after.strftime("%b %d %H:%M:%S %Y GMT"),
        "subjectAltName": [("DNS", name) for name in san],
    }


def cert_info(host, port=443, timeout=8):
    """Return certificate metadata, marking whether the chain is trusted."""
    info = {
        "trusted": None,
        "subject": None,
        "issuer": None,
        "not_before": None,
        "not_after": None,
        "san": [],
        "error": None,
    }
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    cert = None
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                info["trusted"] = True
    except ssl.SSLCertVerificationError as exc:
        info["trusted"] = False
        info["error"] = str(exc)
        cert = _unverified_cert(host, port, timeout)
    except OSError as exc:
        info["error"] = f"{type(exc).__name__}: {exc}"
        return info

    if cert:
        info["subject"] = _flatten(cert.get("subject"))
        info["issuer"] = _flatten(cert.get("issuer"))
        info["not_before"] = cert.get("notBefore")
        info["not_after"] = cert.get("notAfter")
        info["san"] = [value for _, value in cert.get("subjectAltName", [])]
    return info
