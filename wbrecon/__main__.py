"""wb-recon command line entry point.

Usage:
    python -m wbrecon <host> [options]

Run from the directory that contains the ``wbrecon`` package.
"""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__, checks_http, checks_net
from .findings import SEVERITY_ORDER, Finding
from .http import fetch

ALL_CHECKS = [
    "redirect",
    "headers",
    "cookies",
    "tech",
    "cache",
    "cors",
    "methods",
    "paths",
    "errors",
    "open-redirect",
    "tls",
    "email",
    "caa",
    "robots",
    "security-txt",
    "subdomains",
]

_HEADER_CHECKS = {"headers", "cookies", "tech", "cache"}


def _normalize_host(target):
    host = target.strip().rstrip("/")
    if "://" in host:
        host = host.split("://", 1)[1]
    return host.split("/", 1)[0]


def run_checks(target, args):
    """Run every selected check for target and return (host, sorted findings)."""
    host = _normalize_host(target)
    base = f"https://{host}/"
    findings = []

    selected = set(args.only) if args.only else set(ALL_CHECKS)
    if args.skip:
        selected -= set(args.skip)

    timeout = args.timeout
    res = None
    if selected & _HEADER_CHECKS:
        try:
            res = fetch(base, timeout=timeout)
        except Exception as exc:  # noqa: BLE001
            findings.append(
                Finding(
                    id="https-unreachable",
                    title="HTTPS-хост не отвечает",
                    severity="info",
                    category="transport",
                    target=base,
                    evidence=str(exc),
                    reproduce=f"curl -sSI {base}",
                )
            )

    if "redirect" in selected:
        findings += checks_http.check_redirect(host, timeout=timeout)

    if res is not None:
        if "headers" in selected:
            findings += checks_http.check_hsts(res)
            findings += checks_http.check_security_headers(res)
        if "cookies" in selected:
            findings += checks_http.check_cookies(res)
        if "tech" in selected:
            findings += checks_http.check_tech_disclosure(res)
        if "cache" in selected:
            findings += checks_http.check_cache_headers(res)

    if "cors" in selected:
        findings += checks_http.check_cors([base], timeout=timeout)
    if "methods" in selected:
        findings += checks_http.check_methods(base, timeout=timeout)
    if "paths" in selected:
        findings += checks_http.check_paths(base, timeout=timeout)
    if "errors" in selected:
        findings += checks_http.check_error_leak(base, timeout=timeout)
    if "open-redirect" in selected:
        findings += checks_http.check_open_redirect(base, timeout=timeout)
    if "tls" in selected:
        findings += checks_net.check_tls(host, port=args.port, timeout=min(timeout, 8))
    if "email" in selected:
        findings += checks_net.check_email(host, timeout=timeout)
    if "caa" in selected:
        findings += checks_net.check_caa(host, timeout=timeout)
    if "robots" in selected:
        findings += checks_net.check_robots(base, timeout=timeout)
    if "security-txt" in selected:
        findings += checks_net.check_security_txt(base, timeout=timeout)
    if "subdomains" in selected and not args.no_ct:
        findings += checks_net.check_subdomains(host, timeout=max(timeout, 25))

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.category, f.id))
    return host, findings


def _print_report(host, findings):
    print(f"wb-recon {__version__} :: {host}")
    print(f"Найдено записей: {len(findings)}")
    counts = {}
    for item in findings:
        counts[item.severity] = counts.get(item.severity, 0) + 1
    if counts:
        summary = ", ".join(f"{sev}: {counts[sev]}" for sev in SEVERITY_ORDER if sev in counts)
        print(f"По уровням: {summary}")
    print()
    for item in findings:
        print(f"[{item.severity.upper():8}] {item.id} - {item.title}")
        if item.target:
            print(f"    target: {item.target}")
        if item.evidence:
            print(f"    evidence: {item.evidence}")
        if item.reproduce:
            print(f"    reproduce: {item.reproduce}")
        if item.remediation:
            print(f"    remediation: {item.remediation}")
        print()


def build_parser():
    parser = argparse.ArgumentParser(
        prog="wbrecon",
        description="Пассивный рекон и низкоуровневые проверки домена (только стандартная библиотека).",
    )
    parser.add_argument("host", nargs="?", help="домен, например example.com")
    parser.add_argument("--timeout", type=float, default=15, help="таймаут запроса в секундах (по умолчанию 15)")
    parser.add_argument("--port", type=int, default=443, help="порт для TLS-проверки (по умолчанию 443)")
    parser.add_argument("--json", action="store_true", help="вывести отчёт в формате JSON")
    parser.add_argument("--only", nargs="+", choices=ALL_CHECKS, help="запустить только перечисленные проверки")
    parser.add_argument("--skip", nargs="+", choices=ALL_CHECKS, help="исключить перечисленные проверки")
    parser.add_argument("--no-ct", action="store_true", help="не обращаться к CT-логам (crt.sh)")
    parser.add_argument("--list-checks", action="store_true", help="показать доступные проверки и выйти")
    parser.add_argument("--version", action="version", version=f"wbrecon {__version__}")
    return parser


def _configure_output():
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8")
            except Exception:  # noqa: BLE001
                pass


def main(argv=None):
    _configure_output()
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_checks:
        for name in ALL_CHECKS:
            print(name)
        return 0

    if not args.host:
        parser.error("укажите домен, например: python -m wbrecon example.com")

    host, findings = run_checks(args.host, args)
    if args.json:
        payload = {"host": host, "version": __version__, "findings": [f.to_dict() for f in findings]}
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        _print_report(host, findings)

    if any(item.severity in ("critical", "high") for item in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

