#!/usr/bin/env python3
"""Проверка premium.txt: формат каждой ссылки и дубли серверов.

Запуск: python3 scripts/check_keys.py [premium.txt]
Выход 1, если есть строки неверного формата. Дубли только предупреждение.
"""
import re
import sys
from collections import Counter
from urllib.parse import urlsplit

SCHEMES = {"vless", "vmess", "ss", "trojan", "hysteria2", "hysteria", "tuic"}
# scheme://<creds>@<host>:<port>[?params][#name]
LINE_RE = re.compile(r"^(?P<scheme>[a-z0-9]+)://(?P<creds>[^@\s]+)@(?P<host>\[[0-9a-fA-F:.]+\]|[^:/?#\s]+):(?P<port>\d{1,5})(?P<rest>[/?#].*)?$")


def check(path: str) -> int:
    errors: list[str] = []
    endpoints: Counter = Counter()
    first_line: dict = {}
    total = 0
    for n, raw in enumerate(open(path, encoding="utf-8"), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        total += 1
        m = LINE_RE.match(line)
        if m is None:
            if line.startswith("vmess://"):
                # vmess обычно base64-json без host:port в URL, пропускаем формат
                continue
            errors.append(f"строка {n}: неверный формат: {line[:60]}")
            continue
        scheme, port = m["scheme"], int(m["port"])
        if scheme not in SCHEMES:
            errors.append(f"строка {n}: неизвестный протокол {scheme}://")
        if not 1 <= port <= 65535:
            errors.append(f"строка {n}: порт {port} вне диапазона")
        if "#" not in line:
            errors.append(f"строка {n}: нет имени после # (клиент покажет пустое имя)")
        key = (scheme, m["creds"], m["host"].lower(), port)
        endpoints[key] += 1
        first_line.setdefault(key, n)

    dups = {k: c for k, c in endpoints.items() if c > 1}
    extra = sum(c - 1 for c in dups.values())
    print(f"Ключей: {total}, уникальных серверов (протокол+ключ+хост+порт): {len(endpoints)}")
    if dups:
        print(f"Предупреждение: {len(dups)} серверов повторяются, лишних строк {extra}:")
        for (scheme, _creds, host, port), c in sorted(dups.items(), key=lambda kv: -kv[1])[:20]:
            print(f"  {scheme}://…@{host}:{port}  x{c} (первая строка {first_line[(scheme, _creds, host, port)]})")
        if len(dups) > 20:
            print(f"  … и ещё {len(dups) - 20}")
    for e in errors:
        print("ОШИБКА", e)
    print("OK" if not errors else f"Ошибок: {len(errors)}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(check(sys.argv[1] if len(sys.argv) > 1 else "premium.txt"))
