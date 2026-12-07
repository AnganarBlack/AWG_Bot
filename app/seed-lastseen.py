#!/usr/bin/env python3
"""Разовое заполнение lastseen.json из старых снимков бота.

Бот делает снимок туннелей перед каждой правкой, и в `*.runtime` лежит вывод
`awg show dump` на тот момент — со временем последнего рукопожатия каждого пира.
Собрав максимум по всем снимкам, получаем историю активности за всё время их
хранения, вместо того чтобы копить её заново две недели.

Запуск (внутри контейнера бота, где /data — его каталог):
    docker exec awgbot python /app/seed-lastseen.py
Повторный запуск безопасен: значения только растут.
"""
import glob
import json
import os
import sys
import time

BASE = os.environ.get("AWGBOT_BASE", "/data")
BACKUPS = os.path.join(BASE, "backups")
LASTSEEN = os.path.join(BASE, "lastseen.json")

# Отсекаем мусор: рукопожатие не может быть раньше появления самого туннеля
# и не может быть в будущем. В дампах встречаются битые строки.
FLOOR = 1704067200          # 2024-01-01
CEIL = time.time() + 86400


def collect() -> dict:
    found: dict[str, dict[str, int]] = {}
    for path in sorted(glob.glob(os.path.join(BACKUPS, "*", "*.runtime"))):
        tkey = os.path.basename(path).rsplit(".", 1)[0]
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.rstrip("\n").split("\t")
                if len(parts) < 6 or len(parts[0]) != 44 or not parts[0].endswith("="):
                    continue                      # не строка пира
                try:
                    hs = int(parts[4])
                except ValueError:
                    continue
                if not (FLOOR <= hs <= CEIL):
                    continue
                cur = found.setdefault(tkey, {})
                if hs > cur.get(parts[0], 0):
                    cur[parts[0]] = hs
    return found


def main() -> int:
    if not os.path.isdir(BACKUPS):
        print("нет каталога снимков: %s" % BACKUPS)
        return 1
    found = collect()
    try:
        with open(LASTSEEN, encoding="utf-8") as f:
            data = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        data = {}

    added = 0
    for tkey, peers in found.items():
        cur = data.setdefault(tkey, {})
        for pub, hs in peers.items():
            if hs > cur.get(pub, 0):
                cur[pub] = hs
                added += 1

    tmp = LASTSEEN + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1, sort_keys=True)
    os.replace(tmp, LASTSEEN)

    now = time.time()
    for tkey, peers in sorted(found.items()):
        days = sorted(round((now - v) / 86400, 1) for v in peers.values())
        print("%s: восстановлено пиров %d, давность (дней): %s" % (tkey, len(peers), days))
    print("записей обновлено: %d → %s" % (added, LASTSEEN))
    return 0


if __name__ == "__main__":
    sys.exit(main())
