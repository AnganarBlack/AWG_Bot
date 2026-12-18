# -*- coding: utf-8 -*-
"""Smoke-проверка на живом сервере: создать — выдать — удалить, на обоих туннелях.

Гоняется только на самом сервере (нужны docker и контейнеры Amnezia). Проверяет
главное обещание бота: после его работы чужие пиры остаются ровно теми же.
До и после каждой операции сверяются три источника — файл конфига, память
интерфейса и clientsTable.

    /opt/awgbot/venv/bin/python tests/smoke_server.py

Тестовый клиент удаляется всегда, даже если проверка упала посередине.
"""
import importlib.util
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import awgctl
from awgctl import TUNNELS, AwgError

RESULTS = []
NAME_PREFIX = "SMOKE-TEST-"


def check(ok: bool, msg: str) -> bool:
    RESULTS.append((bool(ok), msg))
    print("  %s %s" % ("OK  " if ok else "ПРОВАЛ", msg), flush=True)
    return bool(ok)


def load_decode_vpn():
    here = os.path.dirname(os.path.abspath(__file__))
    for path in (os.path.join(here, "decode-vpn.py"),
                 os.path.join(os.path.dirname(here), "tools", "decode-vpn.py")):
        if os.path.exists(path):
            spec = importlib.util.spec_from_file_location("decode_vpn", path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    return None


def keysets(tkey):
    snap = awgctl.snapshot(TUNNELS[tkey])
    return snap.file_keys, snap.runtime_keys, snap.table_keys


def run_tunnel(tkey: str) -> None:
    t = TUNNELS[tkey]
    print("\n=== %s (%s) ===" % (t.title, t.container), flush=True)

    f0, r0, tb0 = keysets(tkey)
    print("  до: файл %d · память %d · clientsTable %d" % (len(f0), len(r0), len(tb0)))
    check(len(f0) > 0, "туннель читается, пиры на месте")

    free = awgctl.next_free_ip()
    check(free not in {p.ip for p in awgctl.snapshot(t).conf.peers},
          "предложенный свободный адрес %s действительно свободен" % free)

    name = NAME_PREFIX + time.strftime("%H%M%S")
    rec = None
    try:
        rec = awgctl.add_client(tkey, name)
        print("  создан %s → %s" % (name, rec["ip"]))
        f1, r1, tb1 = keysets(tkey)
        pub = rec["pub"]

        check(pub in f1, "новый пир записан в файл конфига (переживёт рестарт)")
        check(pub in r1, "новый пир поднят в памяти интерфейса (без обрыва туннеля)")
        check(pub in tb1, "новый пир занесён в clientsTable (приложение его не сотрёт)")
        check(f1 - {pub} == f0, "в файле не изменился больше никто: %d → %d" % (len(f0), len(f1)))
        check(r1 - {pub} == r0, "в памяти интерфейса не изменился больше никто")
        check(tb1 - {pub} == tb0, "в clientsTable не изменился больше никто")

        names = awgctl.table_name_map(awgctl.snapshot(t).table)
        check(names.get(pub) == name, "имя клиента видно в clientsTable")

        listed = [c for c in awgctl.list_clients(tkey) if c["pub"] == pub]
        check(len(listed) == 1 and listed[0]["ip"] == rec["ip"],
              "клиент виден в списке бота с адресом %s" % rec["ip"])

        # --- выдача файлов ---
        conf = awgctl.build_conf(t, rec["priv"], rec["ip"], rec["server_pub"], rec["psk"])
        parsed = awgctl.parse_conf(conf)
        check(("Address = %s/32" % rec["ip"]) in conf and "PrivateKey = " in conf,
              ".conf собран, адрес и ключ на месте")
        check(len(parsed.peers) == 1 and parsed.peers[0].pubkey == rec["server_pub"],
              ".conf указывает на сервер (%s...)" % rec["server_pub"][:12])
        check(("Endpoint = %s:%d" % (awgctl.HOST_NAME, t.port)) in conf,
              ".conf смотрит на порт %d" % t.port)
        check("SERVERPRIVATE" not in conf and "ListenPort" not in conf,
              "в .conf не утекло ничего серверного")
        if t.obfuscated:
            params = awgctl.obfuscation_params(t)
            check(all(("%s = %s" % (k, v)) in conf for k, v in params.items() if v),
                  "параметры обфускации взяты из живого конфига дословно (%d шт)" % len(params))

        link = awgctl.build_vpn_link(t, rec["priv"], pub, rec["ip"],
                                     rec["server_pub"], rec["psk"], "Anganar smoke")
        check(link.startswith("vpn://") and len(link) > 200, ".vpn собран")
        dv = load_decode_vpn()
        if dv:
            obj = dv.decode(link)
            proto = obj["containers"][0][t.vpn_proto]
            lc = json.loads(proto["last_config"])
            check(obj["defaultContainer"] == t.vpn_container,
                  ".vpn декодируется, контейнер %s" % t.vpn_container)
            check(lc["client_ip"] == rec["ip"] and lc["clientId"] == pub,
                  ".vpn содержит адрес и ключ именно этого клиента")
            check(proto["port"] == str(t.port), ".vpn содержит порт %d" % t.port)
        else:
            check(False, "decode-vpn.py не найден — .vpn не проверен разбором")

        # --- переименование ---
        awgctl.rename_client(tkey, pub, name + "-2")
        names = awgctl.table_name_map(awgctl.snapshot(t).table)
        check(names.get(pub) == name + "-2", "переименование меняет только clientsTable")
        f2, r2, _ = keysets(tkey)
        check(f2 == f1 and r2 == r1, "переименование не тронуло ни файл, ни память")

    finally:
        if rec:
            try:
                awgctl.delete_client(tkey, rec["pub"])
                print("  удалён %s" % rec["ip"])
            except AwgError as e:
                check(False, "тестовый клиент НЕ удалён (%s) — убрать вручную: %s"
                             % (e, rec["pub"]))

    f3, r3, tb3 = keysets(tkey)
    print("  после: файл %d · память %d · clientsTable %d" % (len(f3), len(r3), len(tb3)))
    check(f3 == f0, "файл конфига вернулся ровно к исходному составу пиров")
    check(r3 == r0, "память интерфейса вернулась ровно к исходному составу пиров")
    check(tb3 == tb0, "clientsTable вернулась ровно к исходному составу")

    integ = awgctl.integrity(tkey)
    check(integ["file"] == len(f0), "проверка целостности видит те же %d пиров" % len(f0))


def main():
    print("Smoke на живом сервере. Тестовый клиент создаётся и тут же удаляется.\n"
          "Чужие пиры не трогаются — это и проверяем.", flush=True)
    before_backups = set(awgctl.list_backups())

    stray = []
    for tkey in TUNNELS:
        try:
            run_tunnel(tkey)
        except Exception as e:
            check(False, "туннель %s: непредвиденная ошибка %r" % (tkey, e))
        stray += [c for c in awgctl.list_clients(tkey) if c["name"].startswith(NAME_PREFIX)]

    print("\n=== общее ===", flush=True)
    check(not stray, "тестовых клиентов на сервере не осталось")
    fresh = set(awgctl.list_backups()) - before_backups
    check(bool(fresh), "снимки перед правками сделаны (новых каталогов: %d)" % len(fresh))

    bad = [m for ok, m in RESULTS if not ok]
    print("\nВсего проверок: %d, провалов: %d" % (len(RESULTS), len(bad)), flush=True)
    for m in bad:
        print("  ПРОВАЛ: %s" % m)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
