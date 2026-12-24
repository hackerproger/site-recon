"""HTTP-level checks: transport, headers, cookies, CORS, exposure."""

from __future__ import annotations

import random
import re
import string
from urllib.parse import urljoin, urlsplit

from .findings import Finding
from .http import fetch

SENSITIVE_PATHS = [
    "/.git/HEAD",
    "/.git/config",
    "/.env",
    "/.svn/entries",
    "/.DS_Store",
    "/server-status",
    "/actuator",
    "/actuator/env",
    "/actuator/health",
    "/swagger-ui.html",
    "/v2/api-docs",
    "/v3/api-docs",
    "/graphql",
    "/crossdomain.xml",
    "/package.json",
    "/Dockerfile",
    "/web.config",
    "/backup.zip",
    "/admin/",
    "/api/",
    "/.well-known/security.txt",
    "/robots.txt",
    "/sitemap.xml",
]

PUBLIC_PATHS = {"/robots.txt", "/sitemap.xml", "/.well-known/security.txt"}

STRONG_ERROR_SIGNATURES = [
    "traceback (most recent call last)",
    "stack trace",
    "at java.",
    "java.lang.",
    "whitelabel error page",
    "sqlstate",
    "ora-0",
    "syntax error at or near",
    "fatal error:",
    "undefined index",
]

WEAK_ERROR_SIGNATURES = ["exception", "nginx/", "tomcat", "x-powered-by", "on line "]

OPEN_REDIRECT_PARAMS = [
    "url",
    "redirect",
    "redirect_uri",
    "next",
    "returnUrl",
    "return_url",
    "back",
    "to",
    "target",
]

TECH_HEADERS = [
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-varnish",
    "via",
    "x-cache",
    "x-served-by",
    "x-backend",
    "x-request-id",
    "x-runtime",
    "x-generator",
    "x-debug-token",
]


def check_redirect(host, timeout=15):
    """Does plain HTTP redirect to HTTPS?"""
    http_url = f"http://{host}/"
    try:
        res = fetch(http_url, follow=True, timeout=timeout)
    except Exception as exc:  # noqa: BLE001
        return [
            Finding(
                id="http-unreachable",
                title="HTTP (порт 80) не отвечает",
                severity="info",
                category="transport",
                target=http_url,
                evidence=str(exc),
                reproduce=f"curl -sSI {http_url} | head -n 5",
            )
        ]

    hops = " -> ".join(f"{hop['status']} {hop['url']}" for hop in res.chain)
    if urlsplit(res.url).scheme != "https":
        return [
            Finding(
                id="no-https-redirect",
                title="HTTP не перенаправляется на HTTPS",
                severity="medium",
                category="transport",
                target=http_url,
                evidence=f"Цепочка: {hops}",
                reproduce=f"curl -sSI {http_url} | head -n 5",
                remediation="Настроить 301-редирект с http:// на https:// для всего хоста.",
            )
        ]
    return []


def check_hsts(res):
    findings = []
    hsts = res.header("strict-transport-security")
    if not hsts:
        findings.append(
            Finding(
                id="hsts-missing",
                title="Отсутствует заголовок Strict-Transport-Security",
                severity="medium",
                category="transport",
                target=res.url,
                evidence="В ответе нет Strict-Transport-Security",
                reproduce=f"curl -sSI {res.url} | grep -i strict-transport-security",
                remediation="Добавить: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
            )
        )
        return findings

    lower = hsts.lower()
    max_age = 0
    for part in lower.split(";"):
        part = part.strip()
        if part.startswith("max-age="):
            try:
                max_age = int(part.split("=", 1)[1])
            except ValueError:
                max_age = 0
    if max_age < 15552000:
        findings.append(
            Finding(
                id="hsts-short-max-age",
                title=f"Слишком короткий max-age HSTS ({max_age})",
                severity="low",
                category="transport",
                target=res.url,
                evidence=f"Strict-Transport-Security: {hsts}",
                reproduce=f"curl -sSI {res.url} | grep -i strict-transport-security",
                remediation="Увеличить max-age минимум до 15552000 (180 дней), лучше 31536000.",
            )
        )
    if "includesubdomains" not in lower:
        findings.append(
            Finding(
                id="hsts-no-subdomains",
                title="HSTS без includeSubDomains",
                severity="low",
                category="transport",
                target=res.url,
                evidence=f"Strict-Transport-Security: {hsts}",
                reproduce=f"curl -sSI {res.url} | grep -i strict-transport-security",
                remediation="Добавить includeSubDomains, если все поддомены работают по HTTPS.",
            )
        )
    if "preload" not in lower:
        findings.append(
            Finding(
                id="hsts-no-preload",
                title="HSTS без preload",
                severity="info",
                category="transport",
                target=res.url,
                evidence=f"Strict-Transport-Security: {hsts}",
                reproduce=f"curl -sSI {res.url} | grep -i strict-transport-security",
                remediation="Добавить preload и отправить домен в hstspreload.org.",
            )
        )
    return findings


def check_security_headers(res):
    findings = []
    url = res.url
    csp = res.header("content-security-policy")

    if not csp:
        findings.append(
            Finding(
                id="csp-missing",
                title="Нет Content-Security-Policy",
                severity="medium",
                category="headers",
                target=url,
                evidence="Заголовок отсутствует",
                reproduce=f"curl -sSI {url} | grep -i content-security-policy",
                remediation="Ввести CSP с явными источниками; начать с Content-Security-Policy-Report-Only.",
            )
        )
    else:
        low = csp.lower()
        if "unsafe-inline" in low:
            findings.append(
                Finding(
                    id="csp-unsafe-inline",
                    title="CSP разрешает 'unsafe-inline'",
                    severity="low",
                    category="headers",
                    target=url,
                    evidence=csp[:300],
                    reproduce=f"curl -sSI {url} | grep -i content-security-policy",
                    remediation="Заменить inline-скрипты на nonce или hash.",
                )
            )
        if "unsafe-eval" in low:
            findings.append(
                Finding(
                    id="csp-unsafe-eval",
                    title="CSP разрешает 'unsafe-eval'",
                    severity="low",
                    category="headers",
                    target=url,
                    evidence=csp[:300],
                    reproduce=f"curl -sSI {url} | grep -i content-security-policy",
                    remediation="Убрать eval из кода и запретить 'unsafe-eval'.",
                )
            )
        if "*" in low:
            findings.append(
                Finding(
                    id="csp-wildcard",
                    title="CSP содержит wildcard-источник",
                    severity="low",
                    category="headers",
                    target=url,
                    evidence=csp[:300],
                    reproduce=f"curl -sSI {url} | grep -i content-security-policy",
                    remediation="Заменить * на конкретные домены.",
                )
            )

    if not res.header("x-content-type-options"):
        findings.append(
            Finding(
                id="xcto-missing",
                title="Нет X-Content-Type-Options: nosniff",
                severity="low",
                category="headers",
                target=url,
                evidence="Заголовок отсутствует",
                reproduce=f"curl -sSI {url} | grep -i x-content-type-options",
                remediation="Добавить X-Content-Type-Options: nosniff.",
            )
        )

    if not res.header("x-frame-options") and "frame-ancestors" not in (csp or "").lower():
        findings.append(
            Finding(
                id="clickjacking",
                title="Нет защиты от кликджекинга (X-Frame-Options / frame-ancestors)",
                severity="low",
                category="headers",
                target=url,
                evidence="Нет ни X-Frame-Options, ни frame-ancestors в CSP",
                reproduce=f"curl -sSI {url} | grep -iE 'x-frame-options|content-security-policy'",
                remediation="Добавить X-Frame-Options: SAMEORIGIN или CSP frame-ancestors.",
            )
        )

    if not res.header("referrer-policy"):
        findings.append(
            Finding(
                id="referrer-policy-missing",
                title="Нет Referrer-Policy",
                severity="low",
                category="headers",
                target=url,
                evidence="Заголовок отсутствует",
                reproduce=f"curl -sSI {url} | grep -i referrer-policy",
                remediation="Добавить Referrer-Policy: strict-origin-when-cross-origin.",
            )
        )

    if not res.header("permissions-policy"):
        findings.append(
            Finding(
                id="permissions-policy-missing",
                title="Нет Permissions-Policy",
                severity="info",
                category="headers",
                target=url,
                evidence="Заголовок отсутствует",
                reproduce=f"curl -sSI {url} | grep -i permissions-policy",
                remediation="Ограничить камеру, микрофон, геолокацию через Permissions-Policy.",
            )
        )

    for header in ("cross-origin-opener-policy", "cross-origin-resource-policy"):
        if not res.header(header):
            findings.append(
                Finding(
                    id=f"{header}-missing",
                    title=f"Нет {header}",
                    severity="info",
                    category="headers",
                    target=url,
                    evidence="Заголовок отсутствует",
                    reproduce=f"curl -sSI {url} | grep -i {header}",
                    remediation=f"Добавить {header}: same-origin.",
                )
            )
    return findings


def _cookie_attr(raw, name):
    match = re.search(rf";\s*{name}=([^;]+)", raw, re.IGNORECASE)
    return match.group(1).strip() if match else None


def check_cookies(res):
    findings = []
    for raw in res.all_headers("set-cookie"):
        name = raw.split("=", 1)[0].strip()
        lower = raw.lower()
        if "secure" not in lower:
            findings.append(
                Finding(
                    id=f"cookie-insecure-{name}",
                    title=f"Cookie {name} без флага Secure",
                    severity="medium",
                    category="cookies",
                    target=res.url,
                    evidence=raw[:250],
                    reproduce=f"curl -sSI {res.url} | grep -i 'set-cookie'",
                    remediation="Добавить Secure ко всем cookie.",
                )
            )
        if "httponly" not in lower:
            findings.append(
                Finding(
                    id=f"cookie-no-httponly-{name}",
                    title=f"Cookie {name} без HttpOnly",
                    severity="low",
                    category="cookies",
                    target=res.url,
                    evidence=raw[:250],
                    reproduce=f"curl -sSI {res.url} | grep -i 'set-cookie'",
                    remediation="Добавить HttpOnly к сессионным cookie.",
                )
            )
        if "samesite" not in lower:
            findings.append(
                Finding(
                    id=f"cookie-no-samesite-{name}",
                    title=f"Cookie {name} без SameSite",
                    severity="low",
                    category="cookies",
                    target=res.url,
                    evidence=raw[:250],
                    reproduce=f"curl -sSI {res.url} | grep -i 'set-cookie'",
                    remediation="Добавить SameSite=Lax или Strict.",
                )
            )
        domain = _cookie_attr(raw, "domain")
        if domain and domain.startswith(".") and domain.count(".") >= 2:
            findings.append(
                Finding(
                    id=f"cookie-wide-domain-{name}",
                    title=f"Cookie {name} выставлена на широкий домен {domain}",
                    severity="info",
                    category="cookies",
                    target=res.url,
                    evidence=raw[:250],
                    reproduce=f"curl -sSI {res.url} | grep -i 'set-cookie'",
                    remediation="Сузить Domain до конкретного поддомена, если cookie не нужна другим.",
                )
            )
    return findings


def check_tech_disclosure(res):
    exposed = []
    for name in TECH_HEADERS:
        value = res.header(name)
        if value:
            exposed.append(f"{name}: {value}")
    if not exposed:
        return []
    return [
        Finding(
            id="tech-disclosure",
            title="Заголовки раскрывают технологический стек",
            severity="info",
            category="headers",
            target=res.url,
            evidence="\n".join(exposed),
            reproduce=f"curl -sSI {res.url} | grep -iE 'server|x-powered-by|x-cache|via|x-varnish'",
            remediation="Убрать или обобщить заголовки, раскрывающие версии ПО и внутреннюю инфраструктуру.",
        )
    ]


def check_cache_headers(res):
    cache_control = (res.header("cache-control") or "").lower()
    if "public" in cache_control and not res.header("vary"):
        return [
            Finding(
                id="cache-public-no-vary",
                title="Публичное кеширование без Vary",
                severity="info",
                category="cache",
                target=res.url,
                evidence=f"Cache-Control: {cache_control}",
                reproduce=f"curl -sSI {res.url} | grep -iE 'cache-control|vary|age|x-cache'",
                remediation="Добавить Vary: Origin/Authorization, если ответ от них зависит.",
            )
        ]
    return []


def check_cors(endpoints, timeout=15):
    findings = []
    seen = set()
    for endpoint in endpoints:
        for origin in ("https://evil.example", "null"):
            try:
                res = fetch(endpoint, headers={"Origin": origin}, timeout=timeout)
            except Exception:  # noqa: BLE001
                continue
            acao = res.header("access-control-allow-origin")
            acac = (res.header("access-control-allow-credentials") or "").lower()
            if not acao:
                continue

            key = None
            if acao == origin and origin != "null":
                key = (endpoint, "cors-reflect")
                if key not in seen:
                    seen.add(key)
                    findings.append(
                        Finding(
                            id="cors-reflect",
                            title=f"CORS отражает произвольный Origin ({endpoint})",
                            severity="high" if acac == "true" else "medium",
                            category="cors",
                            target=endpoint,
                            evidence=(
                                f"Origin: {origin} -> Access-Control-Allow-Origin: {acao}; "
                                f"Access-Control-Allow-Credentials: {acac or 'нет'}"
                            ),
                            reproduce=(
                                f"curl -sSI -H 'Origin: {origin}' {endpoint} | grep -i access-control"
                            ),
                            remediation="Проверять Origin по белому списку, а не отражать присланное значение.",
                        )
                    )
            elif acao == "*" and acac == "true":
                key = (endpoint, "cors-star-credentials")
                if key not in seen:
                    seen.add(key)
                    findings.append(
                        Finding(
                            id="cors-star-credentials",
                            title=f"CORS: '*' вместе с Allow-Credentials ({endpoint})",
                            severity="high",
                            category="cors",
                            target=endpoint,
                            evidence=f"Access-Control-Allow-Origin: *; Allow-Credentials: true",
                            reproduce=f"curl -sSI -H 'Origin: https://evil.example' {endpoint} | grep -i access-control",
                            remediation="Указывать конкретный Origin при работе с credentials.",
                        )
                    )
            elif acao == "*":
                key = (endpoint, "cors-star")
                if key not in seen:
                    seen.add(key)
                    findings.append(
                        Finding(
                            id="cors-star",
                            title=f"CORS открыт для любого Origin ({endpoint})",
                            severity="info",
                            category="cors",
                            target=endpoint,
                            evidence="Access-Control-Allow-Origin: *",
                            reproduce=f"curl -sSI -H 'Origin: https://evil.example' {endpoint} | grep -i access-control",
                            remediation="Ограничить список источников, если данные не публичные.",
                        )
                    )
            elif acao == "null":
                key = (endpoint, "cors-null")
                if key not in seen:
                    seen.add(key)
                    findings.append(
                        Finding(
                            id="cors-null",
                            title=f"CORS разрешает Origin: null ({endpoint})",
                            severity="medium",
                            category="cors",
                            target=endpoint,
                            evidence="Access-Control-Allow-Origin: null",
                            reproduce=f"curl -sSI -H 'Origin: null' {endpoint} | grep -i access-control",
                            remediation="Не разрешать null: его подставляет sandbox-iframe и file://.",
                        )
                    )

        try:
            pre = fetch(
                endpoint,
                method="OPTIONS",
                headers={
                    "Origin": "https://evil.example",
                    "Access-Control-Request-Method": "PUT",
                    "Access-Control-Request-Headers": "authorization, content-type",
                },
                timeout=timeout,
            )
            allow_methods = pre.header("access-control-allow-methods")
            if allow_methods and any(
                method in allow_methods.upper() for method in ("PUT", "DELETE", "PATCH")
            ):
                key = (endpoint, "cors-methods")
                if key not in seen:
                    seen.add(key)
                    findings.append(
                        Finding(
                            id="cors-methods",
                            title=f"Preflight разрешает изменяющие методы ({endpoint})",
                            severity="info",
                            category="cors",
                            target=endpoint,
                            evidence=f"Access-Control-Allow-Methods: {allow_methods}",
                            reproduce=(
                                f"curl -sS -X OPTIONS -i -H 'Origin: https://evil.example' "
                                f"-H 'Access-Control-Request-Method: PUT' {endpoint} | grep -i access-control"
                            ),
                            remediation="Перечислить только реально нужные методы.",
                        )
                    )
        except Exception:  # noqa: BLE001
            pass
    return findings


def check_methods(base, timeout=15):
    findings = []
    try:
        res = fetch(base, method="OPTIONS", timeout=timeout)
        allow = res.header("allow")
        if allow:
            findings.append(
                Finding(
                    id="options-allow",
                    title="OPTIONS раскрывает список разрешённых методов",
                    severity="info",
                    category="methods",
                    target=base,
                    evidence=f"Allow: {allow}",
                    reproduce=f"curl -sS -X OPTIONS -i {base} | grep -i '^allow'",
                )
            )
    except Exception:  # noqa: BLE001
        pass

    try:
        res = fetch(base, method="TRACE", timeout=timeout)
        if res.status == 200 and "trace" in res.text(2000).lower():
            findings.append(
                Finding(
                    id="trace-enabled",
                    title="Включён метод TRACE (Cross-Site Tracing)",
                    severity="low",
                    category="methods",
                    target=base,
                    evidence=f"HTTP {res.status}, тело содержит эхо запроса",
                    reproduce=f"curl -sS -X TRACE -i {base} | head -n 20",
                    remediation="Отключить TRACE на сервере и обратном прокси.",
                )
            )
    except Exception:  # noqa: BLE001
        pass
    return findings


def _soft_404_baseline(base, timeout):
    token = "".join(random.choices(string.ascii_lowercase + string.digits, k=14))
    url = urljoin(base, f"/wb-recon-{token}")
    try:
        res = fetch(url, timeout=timeout)
    except Exception:  # noqa: BLE001
        return None
    return {"status": res.status, "length": len(res.body)}


def check_paths(base, timeout=15):
    findings = []
    baseline = _soft_404_baseline(base, timeout)

    for path in SENSITIVE_PATHS:
        url = urljoin(base, path)
        try:
            res = fetch(url, timeout=timeout)
        except Exception:  # noqa: BLE001
            continue
        if res.status != 200:
            continue
        if (
            baseline
            and baseline["status"] == 200
            and abs(len(res.body) - baseline["length"]) < 64
        ):
            continue  # SPA returns the same page for everything
        severity = "info" if path in PUBLIC_PATHS else "medium"
        findings.append(
            Finding(
                id=f"path-{path.strip('/').replace('/', '-')}",
                title=f"Доступен путь {path}",
                severity=severity,
                category="exposure",
                target=url,
                evidence=f"HTTP 200, {len(res.body)} байт: {res.text(200)!r}",
                reproduce=f"curl -sS -i {url} | head -n 20",
                remediation="Закрыть путь или ограничить доступ по IP/авторизации.",
            )
        )
    return findings


def check_error_leak(base, timeout=15):
    token = "".join(random.choices(string.ascii_lowercase + string.digits, k=12))
    url = urljoin(base, f"/wb-recon-{token}")
    try:
        res = fetch(url, timeout=timeout)
    except Exception:  # noqa: BLE001
        return []
    text = res.text(20000).lower()
    strong = [sig for sig in STRONG_ERROR_SIGNATURES if sig in text]
    weak = [sig for sig in WEAK_ERROR_SIGNATURES if sig in text]
    hits = strong if strong else (weak if res.status >= 400 else [])
    if not hits:
        return []
    return [
        Finding(
            id="error-page-leak",
            title="Страница ошибки раскрывает внутренние детали",
            severity="low",
            category="exposure",
            target=url,
            evidence=f"HTTP {res.status}; найдено: {', '.join(hits)}; фрагмент: {res.text(300)!r}",
            reproduce=f"curl -sS -i {url} | head -n 40",
            remediation="Отдавать обобщённую страницу ошибки, детали писать в лог.",
        )
    ]


def check_open_redirect(base, timeout=15):
    findings = []
    base_host = urlsplit(base).hostname
    for param in OPEN_REDIRECT_PARAMS:
        url = f"{base}?{param}=https://evil.example/"
        try:
            res = fetch(url, follow=True, timeout=timeout)
        except Exception:  # noqa: BLE001
            continue
        location = res.chain[0].get("location") if res.chain else None
        if not location:
            continue
        target_host = urlsplit(location).hostname
        if target_host and target_host != base_host:
            findings.append(
                Finding(
                    id=f"open-redirect-{param}",
                    title=f"Возможен открытый редирект через параметр {param}",
                    severity="medium",
                    category="redirect",
                    target=url,
                    evidence=f"Location: {location}",
                    reproduce=f"curl -sSI '{url}' | grep -i '^location'",
                    remediation="Проверять целевой адрес по белому списку или разрешать только относительные пути.",
                )
            )
    return findings
