# wb-recon

Пассивный рекон и низкоуровневые проверки домена. Только стандартная библиотека
Python (3.8+), без сторонних зависимостей.

## Запуск

Из папки, которая содержит пакет `wbrecon`:

```powershell
python -m wbrecon example.com
python -m wbrecon example.com --json
python -m wbrecon example.com --only tls headers email
python -m wbrecon example.com --skip subdomains
python -m wbrecon --list-checks
python -m wbrecon --help
```

Проверки, доступные через `--only`/`--skip`:
`redirect, headers, cookies, tech, cache, cors, methods, paths, errors,
open-redirect, tls, email, caa, robots, security-txt, subdomains`.

Найденные проблемы уровня `high`/`critical` дают код возврата `1`, иначе `0`.

## Структура

| Файл | Назначение |
| --- | --- |
| `__init__.py` | Версия пакета |
| `__main__.py` | CLI-точка входа (`python -m wbrecon ...`) |
| `findings.py` | Модель находки `Finding` |
| `http.py` | Мини-HTTP-клиент на stdlib |
| `tls.py` | Проверка версий TLS и сертификата |
| `dns.py` | DNS-over-HTTPS запросы и CT-логи (crt.sh) |
| `checks_http.py` | HTTP-проверки: заголовки, cookie, CORS, пути |
| `checks_net.py` | Сетевые проверки: TLS, e-mail, CAA, robots, security.txt, CT |

## Ограничения

- Инструмент предназначен для авторизованного тестирования и низкоуровневых
  проверок только тех ресурсов, на которые у вас есть разрешение.
- Часть проверок обращается к внешней сети (целевой хост, DNS-over-HTTPS,
  `crt.sh`); при отсутствии доступа они возвращают информационную находку, а не
  падают.
