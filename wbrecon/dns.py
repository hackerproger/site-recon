"""DNS lookups over DNS-over-HTTPS (no third-party dependencies)."""

from __future__ import annotations

import json
from urllib.parse import quote
from urllib.request import Request, urlopen

USER_AGENT = "wb-recon/1.0 (authorized security testing)"
DOH_ENDPOINTS = [
    "https://dns.google/resolve",
    "https://cloudflare-dns.com/dns-query",
]
TYPE_NAMES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    257: "CAA",
    65: "HTTPS",
}


def query(name, rtype, timeout=10):
    """Return a list of (record_type, value) tuples for name/rtype."""
    last_error = None
    for base in DOH_ENDPOINTS:
        url = f"{base}?name={quote(name)}&type={rtype}"
        req = Request(
            url,
            headers={"Accept": "application/dns-json", "User-Agent": USER_AGENT},
        )
        try:
            with urlopen(req, timeout=timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8", "replace"))
        except Exception as exc:  # noqa: BLE001
            last_error = exc
            continue
        out = []
        for answer in payload.get("Answer") or []:
            record_type = TYPE_NAMES.get(answer.get("type"), str(answer.get("type")))
            data = (answer.get("data") or "").strip()
            if record_type == "TXT":
                data = data.strip('"')
            out.append((record_type, data))
        return out
    raise RuntimeError(f"DNS query failed for {name}/{rtype}: {last_error}")


def crt_sh(domain, timeout=25):
    """Subdomains seen in Certificate Transparency logs."""
    url = f"https://crt.sh/?q=%25.{quote(domain)}&output=json"
    req = Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", "replace")
    rows = json.loads(raw)
    names = set()
    for row in rows:
        for name in (row.get("name_value") or "").splitlines():
            name = name.strip().lower().lstrip("*.")
            if name:
                names.add(name)
    return sorted(names)
