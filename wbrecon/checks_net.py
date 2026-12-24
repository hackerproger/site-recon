"""Network-level checks: TLS, DNS/e-mail, robots.txt, security.txt, CT logs."""

from __future__ import annotations

import json
import ssl
import time
from urllib.parse import urljoin

from . import dns, tls
from .findings import Finding
from .http import fetch

SUSPICIOUS_SUBDOMAIN_WORDS = (
    "dev",
    "test",
    "stage",
    "staging",
    "qa",
    "uat",
    "admin",
    "internal",
    "int",
    "beta",
    "preprod",
    "sandbox",
    "demo",
    "old",
    "legacy",
    "jenkins",
    "git",
    "jira",
    "vpn",
)


def _matches(name, host):
    name = name.lower()
    host = host.lower()
    if name == host:
        return True
    if name.startswith("*."):
        suffix = name[2:]
        return host.endswith("." + suffix) and host.count(".") == suffix.count(".") + 1
    return False


def check_tls(host, port=443, timeout=8):
    findings = []
    versions = tls.probe_versions(host, port, timeout=timeout)
    info = tls.cert_info(host, port, timeout=timeout)

    legacy = [
        name
        for name in ("TLSv1.0", "TLSv1.1")
        if versions.get(name, {}).get("supported")
    ]
    if legacy:
        findings.append(
            Finding(
                id="tls-legacy",
                title=f"Поддерживаются устаревшие версии TLS: {', '.join(legacy)}",
                severity="medium",
                category="tls",
                target=f"{host}:{port}",
                evidence=json.dumps(versions, ensure_ascii=False),
                reproduce=f"openssl s_client -connect {host}:{port} -tls1_1 </dev/null | head -n 5",
                remediation="Отключить TLS 1.0/1.1, оставить 1.2 и 1.3.",
            )
        )
    if not versions.get("TLSv1.3", {}).get("supported"):
        findings.append(
            Finding(
                id="tls13-missing",
                title="TLS 1.3 не поддерживается",
                severity="low",
                category="tls",
                target=f"{host}:{port}",
                evidence=json.dumps(versions, ensure_ascii=False),
                reproduce=f"openssl s_client -connect {host}:{port} -tls1_3 </dev/null | head -n 5",
                remediation="Включить TLS 1.3 на балансировщике.",
            )
        )

    if info.get("trusted") is False:
        findings.append(
            Finding(
                id="cert-untrusted",
                title="Цепочка сертификата не проходит проверку",
                severity="high",
                category="tls",
                target=f"{host}:{port}",
                evidence=info.get("error") or "verify failed",
                reproduce=f"openssl s_client -connect {host}:{port} -servername {host} </dev/null | head -n 20",
                remediation="Отдавать полную цепочку промежуточных сертификатов.",
            )
        )

    not_after = info.get("not_after")
    if not_after:
        try:
            expires = ssl.cert_time_to_seconds(not_after)
        except ValueError:
            expires = None
        if expires is not None:
            days = (expires - time.time()) / 86400
            if days < 0:
                findings.append(
                    Finding(
                        id="cert-expired",
                        title="Сертификат истёк",
                        severity="high",
                        category="tls",
                        target=f"{host}:{port}",
                        evidence=f"notAfter: {not_after}",
                        reproduce=f"echo | openssl s_client -connect {host}:{port} 2>/dev/null | openssl x509 -noout -dates",
                        remediation="Перевыпустить сертификат.",
                    )
                )
            elif days < 30:
                findings.append(
                    Finding(
                        id="cert-expiring",
                        title=f"Сертификат истекает через {int(days)} дн.",
                        severity="medium",
                        category="tls",
                        target=f"{host}:{port}",
                        evidence=f"notAfter: {not_after}",
                        reproduce=f"echo | openssl s_client -connect {host}:{port} 2>/dev/null | openssl x509 -noout -dates",
                        remediation="Настроить автопродление.",
                    )
                )

    san = info.get("san") or []
    if san and not any(_matches(name, host) for name in san):
        findings.append(
            Finding(
                id="cert-san-mismatch",
                title=f"Имя {host} отсутствует в SAN сертификата",
                severity="high",
                category="tls",
                target=f"{host}:{port}",
                evidence="SAN: " + ", ".join(san[:20]),
                reproduce=(
                    f"echo | openssl s_client -connect {host}:{port} -servername {host} "
                    "2>/dev/null | openssl x509 -noout -text | grep -A1 'Subject Alternative Name'"
                ),
                remediation="Выпустить сертификат с SAN, включающим используемое имя хоста.",
            )
        )
    if not san:
        findings.append(
            Finding(
                id="cert-no-san",
                title="В сертификате отсутствует расширение SAN",
                severity="low",
                category="tls",
                target=f"{host}:{port}",
                evidence="subjectAltName не найден",
                reproduce=(
                    f"echo | openssl s_client -connect {host}:{port} 2>/dev/null | "
                    "openssl x509 -noout -text | grep -A1 'Subject Alternative Name'"
                ),
                remediation="Использовать сертификаты с SAN: современные клиенты игнорируют CN.",
            )
        )
    return findings


def check_email(domain, timeout=10):
    """SPF and DMARC posture for the domain."""
    findings = []
    try:
        txt = [value for _, value in dns.query(domain, "TXT", timeout=timeout)]
    except Exception as exc:  # noqa: BLE001
        return [
            Finding(
                id="email-dns-lookup-failed",
                title="Не удалось получить TXT-записи домена",
                severity="info",
                category="email",
                target=domain,
                evidence=str(exc),
                reproduce=f"dig +short TXT {domain} @1.1.1.1",
            )
        ]

    spf = next((value for value in txt if value.lower().startswith("v=spf1")), None)
    if not spf:
        findings.append(
            Finding(
                id="spf-missing",
                title="Нет SPF-записи",
                severity="medium",
                category="email",
                target=domain,
                evidence="TXT-запись v=spf1 не найдена",
                reproduce=f"dig +short TXT {domain} @1.1.1.1 | grep -i spf1",
                remediation="Добавить SPF, оканчивающийся на -all, перечислив только доверенные отправители.",
            )
        )
    else:
        lower = spf.lower()
        if "+all" in lower:
            findings.append(
                Finding(
                    id="spf-permissive",
                    title="SPF разрешает отправку всем (+all)",
                    severity="medium",
                    category="email",
                    target=domain,
                    evidence=spf,
                    reproduce=f"dig +short TXT {domain} @1.1.1.1 | grep -i spf1",
                    remediation="Заменить +all на -all (или ~all), разрешив только нужные источники.",
                )
            )
        elif "~all" in lower:
            findings.append(
                Finding(
                    id="spf-softfail",
                    title="SPF использует ~all (softfail)",
                    severity="low",
                    category="email",
                    target=domain,
                    evidence=spf,
                    reproduce=f"dig +short TXT {domain} @1.1.1.1 | grep -i spf1",
                    remediation="По возможности перейти на -all (hardfail).",
                )
            )
        elif "-all" not in lower:
            findings.append(
                Finding(
                    id="spf-no-all",
                    title="SPF без явного механизма all",
                    severity="low",
                    category="email",
                    target=domain,
                    evidence=spf,
                    reproduce=f"dig +short TXT {domain} @1.1.1.1 | grep -i spf1",
                    remediation="Добавить завершающий -all.",
                )
            )
        if lower.count("v=spf1") > 1:
            findings.append(
                Finding(
                    id="spf-multiple",
                    title="Несколько SPF-записей",
                    severity="low",
                    category="email",
                    target=domain,
                    evidence=", ".join(v for v in txt if v.lower().startswith("v=spf1")),
                    reproduce=f"dig +short TXT {domain} @1.1.1.1 | grep -i spf1",
                    remediation="Оставить ровно одну SPF-запись и объединить механизмы.",
                )
            )

    try:
        dmarc_txt = [value for _, value in dns.query(f"_dmarc.{domain}", "TXT", timeout=timeout)]
    except Exception:  # noqa: BLE001
        dmarc_txt = []
    dmarc = next((value for value in dmarc_txt if "v=dmarc1" in value.lower()), None)
    if not dmarc:
        findings.append(
            Finding(
                id="dmarc-missing",
                title="Нет DMARC-записи",
                severity="medium",
                category="email",
                target=f"_dmarc.{domain}",
                evidence="TXT-запись v=DMARC1 не найдена",
                reproduce=f"dig +short TXT _dmarc.{domain} @1.1.1.1",
                remediation="Добавить DMARC (_dmarc.<домен>) с политикой p=quarantine или p=reject.",
            )
        )
    else:
        lower = dmarc.lower()
        if "p=none" in lower:
            findings.append(
                Finding(
                    id="dmarc-none",
                    title="DMARC только мониторит (p=none)",
                    severity="low",
                    category="email",
                    target=f"_dmarc.{domain}",
                    evidence=dmarc,
                    reproduce=f"dig +short TXT _dmarc.{domain} @1.1.1.1",
                    remediation="После сбора отчётов перейти к p=quarantine, затем к p=reject.",
                )
            )
        if "rua=" not in lower:
            findings.append(
                Finding(
                    id="dmarc-no-rua",
                    title="DMARC без адреса для отчётов (rua)",
                    severity="info",
                    category="email",
                    target=f"_dmarc.{domain}",
                    evidence=dmarc,
                    reproduce=f"dig +short TXT _dmarc.{domain} @1.1.1.1",
                    remediation="Добавить rua=mailto:... для получения агрегированных отчётов.",
                )
            )
    return findings


def check_caa(domain, timeout=10):
    """Certificate Authority Authorization records."""
    try:
        records = dns.query(domain, "CAA", timeout=timeout)
    except Exception as exc:  # noqa: BLE001
        return [
            Finding(
                id="caa-lookup-failed",
                title="Не удалось получить CAA-записи",
                severity="info",
                category="dns",
                target=domain,
                evidence=str(exc),
                reproduce=f"dig +short CAA {domain} @1.1.1.1",
            )
        ]
    if records:
        return []
    return [
        Finding(
            id="caa-missing",
            title="Нет CAA-записей",
            severity="low",
            category="dns",
            target=domain,
            evidence="CAA не настроен",
            reproduce=f"dig +short CAA {domain} @1.1.1.1",
            remediation="Ограничить выпуск сертификатов CAA-записями с нужными удостоверяющими центрами.",
        )
    ]



def check_robots(base, timeout=15):
    """robots.txt reachability and accidental exposure of internal paths."""
    url = urljoin(base, "/robots.txt")
    try:
        res = fetch(url, timeout=timeout)
    except Exception:  # noqa: BLE001
        return []
    if res.status != 200:
        return [
            Finding(
                id="robots-missing",
                title="robots.txt недоступен",
                severity="info",
                category="exposure",
                target=url,
                evidence=f"HTTP {res.status}",
                reproduce=f"curl -sS -i {url} | head -n 20",
            )
        ]
    body = res.text(50000)
    disallow = [
        line.split(":", 1)[1].strip()
        for line in body.splitlines()
        if line.lower().startswith("disallow:")
    ]
    interesting = (
        "admin",
        "api",
        "private",
        "internal",
        "backup",
        "config",
        ".git",
        ".env",
        "sql",
        "db",
        "test",
        "dev",
        "staging",
    )
    sensitive = sorted(
        {
            path
            for path in disallow
            if path and path != "/" and any(word in path.lower() for word in interesting)
        }
    )
    if not sensitive:
        return []
    return [
        Finding(
            id="robots-sensitive-paths",
            title="robots.txt раскрывает служебные пути",
            severity="info",
            category="exposure",
            target=url,
            evidence="\n".join(sensitive[:50]),
            reproduce=f"curl -sS {url} | grep -iE 'Disallow:.*(admin|api|internal|config|backup)'",
            remediation="Не перечислять в robots.txt пути с ограниченным доступом: robots.txt не защищает ресурсы.",
        )
    ]



def check_security_txt(base, timeout=15):
    """RFC 9116 security.txt presence and required fields."""
    url = urljoin(base, "/.well-known/security.txt")
    try:
        res = fetch(url, timeout=timeout)
    except Exception:  # noqa: BLE001
        return []
    if res.status != 200:
        return [
            Finding(
                id="security-txt-missing",
                title="Нет /.well-known/security.txt",
                severity="info",
                category="exposure",
                target=url,
                evidence=f"HTTP {res.status}",
                reproduce=f"curl -sS -i {url} | head -n 20",
                remediation="Опубликовать security.txt (RFC 9116) с контактами для сообщений об уязвимостях.",
            )
        ]
    body = res.text(20000)
    lower = body.lower()
    findings = []
    if "contact:" not in lower:
        findings.append(
            Finding(
                id="security-txt-no-contact",
                title="security.txt без поля Contact",
                severity="low",
                category="exposure",
                target=url,
                evidence=body[:300],
                reproduce=f"curl -sS {url}",
                remediation="Добавить хотя бы одно поле Contact (mailto: или https:).",
            )
        )
    if "expires:" not in lower:
        findings.append(
            Finding(
                id="security-txt-no-expires",
                title="security.txt без поля Expires",
                severity="info",
                category="exposure",
                target=url,
                evidence=body[:300],
                reproduce=f"curl -sS {url}",
                remediation="Добавить поле Expires: RFC 9116 требует его наличия.",
            )
        )
    return findings


def check_subdomains(domain, timeout=25):
    """Subdomains from Certificate Transparency logs, flagging staging/admin names."""
    try:
        names = dns.crt_sh(domain, timeout=timeout)
    except Exception as exc:  # noqa: BLE001
        return [
            Finding(
                id="ct-lookup-failed",
                title="Не удалось получить данные из CT-логов",
                severity="info",
                category="dns",
                target=domain,
                evidence=str(exc),
                reproduce=f"curl -sS 'https://crt.sh/?q=%25.{domain}&output=json' | head",
            )
        ]
    findings = [
        Finding(
            id="ct-subdomains-found",
            title=f"В CT-логах найдено поддоменов: {len(names)}",
            severity="info",
            category="dns",
            target=domain,
            evidence="\n".join(names[:50]),
            reproduce=f"curl -sS 'https://crt.sh/?q=%25.{domain}&output=json' | head",
        )
    ]
    suspicious = sorted(
        name
        for name in names
        if any(word in name.split(".")[0].lower() for word in SUSPICIOUS_SUBDOMAIN_WORDS)
    )
    if suspicious:
        findings.append(
            Finding(
                id="ct-suspicious-subdomains",
                title="CT-логи раскрывают потенциально служебные поддомены",
                severity="info",
                category="dns",
                target=domain,
                evidence="\n".join(suspicious[:50]),
                reproduce=(
                    f"curl -sS 'https://crt.sh/?q=%25.{domain}&output=json' | "
                    "grep -iE 'dev|test|stage|admin|internal'"
                ),
                remediation="Убедиться, что служебные окружения недоступны публично или закрыты авторизацией.",
            )
        )
    return findings

