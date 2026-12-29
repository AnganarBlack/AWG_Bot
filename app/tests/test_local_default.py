# -*- coding: utf-8 -*-
"""Основной (локальный) сервер убирается как любой другой; сервер по умолчанию
переезжает на следующий; мониторинг убранного сервера замолкает; проверка из РФ:
TCP-зонд, запасной путь при сломанном check-udp и тревога «проверка не работает»."""
import json
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("AWGBOT_TOKEN", "0:фальшивый-токен-для-тестов")

import awgctl
import fixtures
import monitor
import servers
import test_servers as ts
import test_uninstall as tu
from awgctl import AwgError

UNINST_OK = tu.UNINST_OK


class LocalBase(ts.Base):
    def setUp(self):
        super().setUp()
        servers.init_servers()
        self.local_ops = []
        self.reply = {"uninstall-amnezia": (UNINST_OK, "", 0),
                      "uninstall-amnezia-plan": ("PLAN container running\nPLAN image amnezia-awg2\nPLAN port 46102\n"
                                                 "PLAN dir /opt/amnezia/amnezia-awg2\nPLAN network amnezia-dns-net\n", "", 0)}
        self.saved_local = awgctl.local_wrapper_run

        def local(op, timeout=240):
            self.local_ops.append(op)
            return self.reply[op]
        awgctl.local_wrapper_run = local

    def tearDown(self):
        awgctl.local_wrapper_run = self.saved_local
        super().tearDown()


class TestLocalRemoval(LocalBase):
    def test_uninstall_local_runs_locally_without_key_and_riga_becomes_default(self):
        state = {"clients": {"PUBF": {"tunnel": "awg2", "name": "Ф"}, "PUBR": {"tunnel": "riga", "name": "Р"}}}
        res = servers.uninstall_amnezia(state, "awg2")
        self.assertTrue(res["removed"] and res["local"])
        self.assertEqual(self.local_ops, ["uninstall-amnezia"])
        self.assertEqual(self.rexec_calls, [])                    # ни по SSH, ни revoke
        self.assertEqual(res["default"], "riga")
        self.assertEqual(awgctl.default_key(), "riga")
        self.assertEqual(servers.load_default(), "riga")
        self.assertEqual(list(awgctl.TUNNELS), ["riga"])
        self.assertEqual(list(state["clients"]), ["PUBR"])        # клиенты Финляндии стёрты, Риги целы
        self.assertIsNone(servers.find_archive("awg2"))
        # перезапуск бота: awg2 не воскресает
        servers.init_servers()
        self.assertEqual(list(awgctl.TUNNELS), ["riga"])

    def test_local_container_failure_keeps_everything(self):
        self.reply["uninstall-amnezia"] = ("STEP container FAIL busy\nRESULT partial\n", "", 3)
        state = {"clients": {"PUBF": {"tunnel": "awg2", "name": "Ф"}}}
        res = servers.uninstall_amnezia(state, "awg2")
        self.assertFalse(res["removed"])
        self.assertIn("awg2", awgctl.TUNNELS)
        self.assertEqual(awgctl.default_key(), "awg2")
        self.assertIn("PUBF", state["clients"])

    def test_disconnect_only_local_archives_and_switches_default(self):
        state = {"clients": {"PUBF": {"tunnel": "awg2", "name": "Ф"}}}
        res = servers.remove_server(state, "awg2")
        self.assertEqual(res["default"], "riga")
        self.assertEqual(self.local_ops, [])
        self.assertNotIn("PUBF", state["clients"])
        arch = servers.find_archive("awg2")
        self.assertIn("PUBF", arch[1]["clients"])

    def test_last_server_refused_everywhere(self):
        servers.remove_server({"clients": {}}, "awg2")
        for fn in (lambda: servers.remove_server({"clients": {}}, "riga"),
                   lambda: servers.uninstall_amnezia({"clients": {}}, "riga"),
                   lambda: servers.uninstall_plan("riga")):
            with self.assertRaises(AwgError):
                fn()
        self.assertIn("riga", awgctl.TUNNELS)
        self.assertEqual(self.local_ops + [o for _, o in self.rexec_calls if o.startswith("uninstall")], [])

    def test_default_follows_order_and_add_keeps_it(self):
        servers.add_server("203.0.113.7", ts.PASSWORD, "Амстердам", "🇳🇱", connect=lambda *a: ts.FakeConn(*a))
        self.assertEqual(awgctl.default_key(), "awg2")           # добавление не меняет default
        servers.remove_server({"clients": {}}, "awg2")
        self.assertEqual(awgctl.default_key(), "riga")           # дальше — по порядку в файле
        servers.remove_server({"clients": {}}, "riga")
        self.assertEqual(awgctl.default_key(), "s203_0_113_7")
        self.assertEqual(servers.load_default(), "s203_0_113_7")

    def test_removing_non_default_keeps_default(self):
        servers.remove_server({"clients": {}}, "riga")
        self.assertEqual(awgctl.default_key(), "awg2")

    def test_default_when_none_set_and_add(self):
        awgctl.DEFAULT_KEY = ""
        servers.add_server("203.0.113.7", ts.PASSWORD, "A", "", connect=lambda *a: ts.FakeConn(*a))
        self.assertEqual(servers.load_default(), "awg2")         # «первый в списке»

    def test_monitor_state_removed_and_not_inherited(self):
        servers.remove_server({"clients": {}}, "awg2") if False else None
        legacy = os.path.join(self.d, "monitor_state.json")
        riga = os.path.join(self.d, "monitor_state.riga.json")
        open(legacy, "w").write("{}")
        open(riga, "w").write("{}")
        servers.uninstall_amnezia({"clients": {}}, "awg2")
        self.assertFalse(os.path.exists(legacy))
        self.assertTrue(os.path.exists(riga))                    # состояние Риги остаётся за Ригой
        self.assertEqual(servers.monitor_state_file("riga"), riga)


class TestLocalUI(LocalBase):
    @classmethod
    def setUpClass(cls):
        try:
            import bot as botmod
        except ImportError as e:
            raise unittest.SkipTest(str(e))
        cls.b = botmod

    def setUp(self):
        super().setUp()
        b = self.b
        self.edits = []
        self.orig = (b.safe_edit, b.is_admin, b.is_owner, b.save_state, b.notify_admins,
                     b.bot.answer_callback_query, b.BASE, b.MONITOR_STATE_PATH)
        b.safe_edit = lambda chat, mid, text, kb: self.edits.append((text, kb))
        b.is_admin = b.is_owner = lambda uid: True
        b.save_state = lambda: None
        b.notify_admins = lambda *a, **k: None
        b.bot.answer_callback_query = lambda *a, **k: None
        b.BASE = self.d
        b.MONITOR_STATE_PATH = os.path.join(self.d, "monitor_state.json")
        self.cb = types.SimpleNamespace(id="1", from_user=types.SimpleNamespace(id=7))
        self.saved_clients = dict(b.STATE.get("clients", {}))
        b.STATE["clients"] = {"PUBF": {"tunnel": "awg2", "name": "Ф"}, "PUBR": {"tunnel": "riga", "name": "Р"}}

    def tearDown(self):
        b = self.b
        (b.safe_edit, b.is_admin, b.is_owner, b.save_state, b.notify_admins,
         b.bot.answer_callback_query, b.BASE, b.MONITOR_STATE_PATH) = self.orig
        b.STATE["clients"] = self.saved_clients
        b.SRV_BUSY.clear()
        super().tearDown()

    def buttons(self, kb):
        return [(x.text, x.callback_data) for row in kb.keyboard for x in row]

    def test_servers_screen_shows_star_and_finland_removable(self):
        b = self.b
        b.route(self.cb, 7, 100, "srv")
        text, kb = self.edits[-1]
        self.assertIn("⭐ <b>🇫🇮 Финляндия</b>", text)
        self.assertIn("• <b>🇱🇻 Рига</b>", text)
        self.assertIn("здесь работает бот", text)
        b.route(self.cb, 7, 100, "srv_rm")
        self.assertEqual([c for _, c in self.buttons(self.edits[-1][1])][:2], ["srv_rm1:awg2", "srv_rm1:riga"])

    def test_confirm_screens_for_finland(self):
        b = self.b
        b.route(self.cb, 7, 100, "srv_rm1:awg2")
        text, kb = self.edits[-1]
        self.assertIn("продолжит работать на этом сервере", text)
        self.assertIn("по умолчанию", text)
        self.assertIn("Рига", text)
        b.route(self.cb, 7, 100, "srv_rm3:awg2")
        text, kb = self.edits[-1]
        self.assertIn("продолжит работать на этом сервере", text)
        self.assertIn("галерея", text)
        self.assertIn("ВСЕ клиенты", text)
        self.assertEqual(self.local_ops, ["uninstall-amnezia-plan"])
        self.assertIn("awg2", awgctl.TUNNELS)

    def test_execute_finland_uninstall_then_menu_uses_riga(self):
        b = self.b
        b.route(self.cb, 7, 100, "srv_rm4:awg2")
        text = self.edits[-1][0]
        self.assertIn("Amnezia на сервере", text)
        self.assertIn("Бот продолжает работать на этом сервере", text)
        self.assertIn("Рига", text)
        self.assertNotIn("awg2", awgctl.TUNNELS)
        self.assertNotIn("PUBF", b.STATE["clients"])
        self.assertIn("PUBR", b.STATE["clients"])
        kb = b.main_menu(7)
        datas = [c for _, c in self.buttons(kb)]
        self.assertFalse([d for d in datas if "awg2" in d])
        b.route(self.cb, 7, 100, "cfg")                 # один сервер — сразу его экран
        datas = [c for _, c in self.buttons(self.edits[-1][1])]
        self.assertIn("list:all:riga:0", datas)
        self.assertIn("stale:riga:0", datas)
        self.assertFalse([d for d in datas if "awg2" in d])
        # последний сервер убрать нельзя
        b.route(self.cb, 7, 100, "srv_rm1:riga")
        self.assertIn("последний", self.edits[-1][0])
        b.route(self.cb, 7, 100, "srv")
        self.assertNotIn("srv_rm", " ".join(c for _, c in self.buttons(self.edits[-1][1])))

    def test_stale_button_of_removed_server_goes_to_menu(self):
        b = self.b
        servers.remove_server(b.STATE, "awg2")
        shown = []
        orig = b.show_menu
        b.show_menu = lambda chat, mid=None, text=None: shown.append(mid)
        try:
            b.on_callback(types.SimpleNamespace(
                id="1", data="list:all:awg2:0", from_user=types.SimpleNamespace(id=7),
                message=types.SimpleNamespace(chat=types.SimpleNamespace(id=7), message_id=55)))
        finally:
            b.show_menu = orig
        self.assertEqual(shown, [55])

    def test_new_config_marks_default(self):
        b = self.b
        b.route(self.cb, 7, 100, "new")
        labels = [t for t, _ in self.buttons(self.edits[-1][1])]
        self.assertTrue(labels[0].startswith("⭐ "))


class TestMonitorAfterRemoval(LocalBase):
    @classmethod
    def setUpClass(cls):
        try:
            import bot as botmod
        except ImportError as e:
            raise unittest.SkipTest(str(e))
        cls.b = botmod

    def setUp(self):
        super().setUp()
        b = self.b
        self.msaved = (b.BASE, b.MONITOR_STATE_PATH, b._docker_run, awgctl.remote_run, b.STATE.get("monitor"),
                      b._dispatch_alerts, b.RU_TCP_GAP_SEC, monitor.run_ru_check, monitor.resolve_ru_nodes)
        b.BASE = self.d
        b.MONITOR_STATE_PATH = os.path.join(self.d, "monitor_state.json")
        b.RU_TCP_GAP_SEC = 0
        b._LAST_RU_CALL[0] = 0.0
        self.sent = []
        b._dispatch_alerts = lambda alerts, rt: self.sent.extend(alerts)
        monitor.resolve_ru_nodes = lambda cfg: ["ru1", "ru2", "ru3"]
        b.STATE["monitor"] = dict(monitor.default_config(), local_enabled=False)

    def tearDown(self):
        b = self.b
        (b.BASE, b.MONITOR_STATE_PATH, b._docker_run, awgctl.remote_run, m, b._dispatch_alerts,
         b.RU_TCP_GAP_SEC, monitor.run_ru_check, monitor.resolve_ru_nodes) = self.msaved
        if m is None:
            b.STATE.pop("monitor", None)
        else:
            b.STATE["monitor"] = m
        super().tearDown()

    def test_removed_server_is_not_monitored_and_riga_state_stays_separate(self):
        b = self.b
        calls = []
        monitor.run_ru_check = lambda host, port, nodes, kind="udp": (calls.append((host, kind)) or {})
        servers.remove_server(b.STATE, "awg2")
        self.assertEqual(b.monitored_tunnels(), ["riga"])
        self.assertEqual(b.monitor_state_path("riga"), os.path.join(self.d, "monitor_state.riga.json"))
        b.run_monitor_once(now=50000.0)
        self.assertTrue(calls and all(h == "198.51.100.17" for h, _ in calls))
        self.assertFalse(os.path.exists(os.path.join(self.d, "monitor_state.json")))   # состояние Финляндии не воскресает
        b.render_monitor(1, 2) if False else None

    def test_removal_during_a_tick_writes_and_sends_nothing(self):
        b = self.b
        def slow_check(host, port, nodes, kind="udp"):
            servers.remove_server(b.STATE, "awg2")        # убрали, пока шла проверка
            return {n: [{"error": "Connection refused"}] for n in nodes}
        monitor.run_ru_check = slow_check
        b.STATE["monitor"]["ru_consecutive"] = 1
        note = b.run_monitor_once(now=60000.0)
        self.assertEqual(self.sent, [])
        self.assertFalse(os.path.exists(os.path.join(self.d, "monitor_state.json")))
        self.assertNotIn("awg2", awgctl.TUNNELS)

    def test_monitor_screen_with_only_riga_uses_its_port(self):
        b = self.b
        servers.remove_server(b.STATE, "awg2")
        edits = []
        orig = b.safe_edit
        b.safe_edit = lambda chat, mid, text, kb: edits.append(text)
        try:
            b.render_monitor(1, 2)
        finally:
            b.safe_edit = orig
        self.assertIn("198.51.100.17:", edits[-1])
        self.assertNotIn("46102", edits[-1])

    def test_tcp_block_from_ru_raises_alert_and_recovers(self):
        b = self.b
        b.STATE["monitor"]["ru_consecutive"] = 2
        udp = lambda nodes: {n: [{"address": "x", "timeout": 1}] for n in nodes}      # молчание — как у здорового
        mode = {"tcp": "blocked"}
        def chk(host, port, nodes, kind="udp"):
            if kind == "udp":
                return udp(nodes)
            if kind == "ping":
                if mode["tcp"] == "blocked":
                    return {n: [[["TIMEOUT", 3.0, host]]] for n in nodes}
                return {n: [[["OK", 0.03, host]]] for n in nodes}
            if mode["tcp"] == "blocked":
                return {n: [{"error": "Connection timed out"}] for n in nodes}
            return {n: [{"address": host, "time": 0.04}] for n in nodes}
        monitor.run_ru_check = chk
        b.run_monitor_once(now=70000.0)
        self.assertEqual(self.sent, [])                          # первая серия — ещё не тревога
        b._LAST_RU_CALL[0] = 0.0
        b.run_monitor_once(now=70000.0 + 900)
        fails = [a for a in self.sent if a.key == "ru" and a.kind == "fail"]
        self.assertEqual(len(fails), 1)
        self.assertIn("Недоступен из РФ", fails[0].text)
        self.assertIn("• ru1 — Connection timed out", fails[0].text)
        self.assertNotIn("ping и tcp", fails[0].text)
        self.assertNotIn("(ping)", fails[0].text)
        b._LAST_RU_CALL[0] = 0.0
        b.run_monitor_once(now=70000.0 + 1800)                   # тревога держится — без повторов
        self.assertEqual(len([a for a in self.sent if a.kind == "fail"]), 1)
        mode["tcp"] = "ok"
        b._LAST_RU_CALL[0] = 0.0
        b.run_monitor_once(now=70000.0 + 2700)
        self.assertEqual(len([a for a in self.sent if a.key == "ru" and a.kind == "recover"]), 1)

    def test_tcp_timeout_on_some_nodes_is_not_an_ip_block(self):
        """Как живая Рига: часть нод не открывает SSH, другие открывают за 50 мс."""
        b = self.b
        self.sent.clear()
        def chk(host, port, nodes, kind="udp"):
            if kind == "udp":
                return {n: [{"address": "x", "timeout": 1}] for n in nodes}
            if kind == "ping":
                return {n: [[["TIMEOUT", 3.0, host]]] for n in nodes}   # ICMP на Риге отфильтрован
            # ru2 жив, ru1 и ru3 — таймаут: раньше это была бы ложная тревога
            return {"ru1": [{"error": "Connection timed out"}],
                    "ru2": [{"address": host, "time": 0.05}],
                    "ru3": [{"error": "Connection timed out"}]}
        monitor.run_ru_check = chk
        b._LAST_RU_CALL[0] = 0.0
        b.run_monitor_once(now=110000.0)
        b._LAST_RU_CALL[0] = 0.0
        b.run_monitor_once(now=110000.0 + 900)
        self.assertEqual([a for a in self.sent if a.key == "ru"], [])

    def test_check_udp_broken_falls_back_to_tcp(self):
        b = self.b
        def chk(host, port, nodes, kind="udp"):
            if kind == "udp":
                raise RuntimeError("HTTP Error 500")
            return {n: [{"address": host, "time": 0.04}] for n in nodes}
        monitor.run_ru_check = chk
        note = b.run_monitor_once(now=80000.0)
        self.assertIn("запасной путь", note)
        self.assertEqual(self.sent, [])
        rt = monitor.load_runtime(b.monitor_state_path("awg2"))
        self.assertEqual(rt.ru_api_fail_streak, 0)

    def test_check_host_down_alerts_once_after_it_persists(self):
        b = self.b
        def boom(*a, **k):
            raise RuntimeError("HTTP Error 500")
        monitor.run_ru_check = boom
        servers.remove_server(b.STATE, "riga")                    # один сервер — проще считать
        t = 90000.0
        for i in range(12):                                       # раз в ~2 мин, как RU_RETRY_SEC
            b._LAST_RU_CALL[0] = 0.0
            b.run_monitor_once(now=t)
            t += b.RU_RETRY_SEC + 1
        api = [a for a in self.sent if a.key == "ru_api"]
        self.assertEqual(len(api), 1)
        self.assertEqual(api[0].kind, "fail")
        self.assertIn("Проверка из РФ не работает", api[0].text)
        self.assertIn("HTTP Error 500", api[0].text)
        # восстановилось → одно сообщение «снова работает», с правкой прежнего
        monitor.run_ru_check = lambda host, port, nodes, kind="udp": {n: [{"address": host, "time": 0.04}] for n in nodes}
        b._LAST_RU_CALL[0] = 0.0
        b.run_monitor_once(now=t + 1000)
        rec = [a for a in self.sent if a.key == "ru_api" and a.kind == "recover"]
        self.assertEqual(len(rec), 1)
        self.assertIn("снова работает", rec[0].text)


class TestMonitorUnits(unittest.TestCase):
    def test_local_ssh_blip_needs_two_ticks(self):
        from monitor import LocalSnapshot
        rt, cfg = monitor.Runtime(), monitor.default_config()
        snap = LocalSnapshot(unreachable=True, error="timeout")
        self.assertEqual(monitor.tick_local(1, cfg, rt, snap), [])
        self.assertEqual(rt.local_health, "ok")
        al = monitor.tick_local(2, cfg, rt, snap)
        self.assertEqual(al, [])                      # «не отвечает по SSH» в чат не шлём
        self.assertEqual(rt.local_health, "unreachable")
        ok = LocalSnapshot(container_exists=True, running=True, status="running",
                           iface_up=True, listen_port=46102)
        self.assertEqual(monitor.tick_local(3, cfg, rt, ok), [])   # и парного «снова в порядке» нет
        self.assertEqual(rt.local_health, "ok")

    def test_classify_tcp(self):
        c = monitor.classify_tcp_result
        self.assertEqual(c([{"address": "1.2.3.4", "time": 0.03}]), "ok")
        self.assertEqual(c([{"error": "Connection timed out"}]), "blocked")
        self.assertEqual(c([{"error": "Connection refused"}]), "blocked")
        self.assertEqual(c(None), "unknown")
        self.assertEqual(c([]), "unknown")
        self.assertEqual(c({"error": "limit_exceeded"}), "unknown")

    def test_tcp_blocked_threshold(self):
        ok, bad = [{"address": "x", "time": 0.1}], [{"error": "Connection timed out"}]
        self.assertFalse(monitor.tcp_blocked({"a": ok, "b": ok, "c": bad}))       # одна нода — это её маршрут
        self.assertFalse(monitor.tcp_blocked({"a": ok, "b": bad, "c": bad}))      # живой ответ одной ноды — IP достижим
        self.assertFalse(monitor.tcp_blocked({"a": None, "b": None}))
        self.assertFalse(monitor.tcp_blocked({"a": bad, "b": bad, "c": None}))    # неполный замер, не большинство
        self.assertFalse(monitor.tcp_blocked({"a": ok, "b": bad}, "all"))
        self.assertTrue(monitor.tcp_blocked({"a": bad, "b": bad}, "all"))
        self.assertTrue(monitor.tcp_blocked({"a": bad, "b": bad, "c": bad}))

    def test_udp_silence_is_still_not_an_alarm(self):
        silent = {n: [{"address": "x", "timeout": 1}] for n in "abc"}
        self.assertFalse(monitor.ru_hard_fail(silent))

    def test_api_alarm_needs_streak_and_time(self):
        rt, cfg = monitor.Runtime(), monitor.default_config()
        self.assertEqual(monitor.tick_ru_api(0, cfg, rt, "HTTP Error 500"), [])
        self.assertEqual(monitor.tick_ru_api(120, cfg, rt, "HTTP Error 500"), [])
        self.assertEqual(monitor.tick_ru_api(240, cfg, rt, "HTTP Error 500"), [])      # 3 подряд, но всего 4 мин
        al = monitor.tick_ru_api(700, cfg, rt, "HTTP Error 500")
        self.assertEqual([(a.key, a.kind) for a in al], [("ru_api", "fail")])
        self.assertEqual(monitor.tick_ru_api(900, cfg, rt, "HTTP Error 500"), [])      # без повторов
        rec = monitor.tick_ru(1000, cfg, rt, {"ru1": [{"address": "x", "timeout": 1}]}, "h")
        self.assertEqual([(a.key, a.kind) for a in rec], [("ru_api", "recover")])
        self.assertFalse(rt.ru_api_alarm)

    def test_runtime_roundtrip_with_new_fields(self):
        rt = monitor.Runtime(ru_api_alarm=True, ru_cause="tcp")
        self.assertTrue(monitor.Runtime.from_json(rt.to_json()).ru_api_alarm)
        self.assertEqual(monitor.Runtime.from_json({"local_health": "ok"}).ru_api_fail_streak, 0)   # старый файл

    def test_classify_ping_and_combined_block(self):
        ok_ping = [[["OK", 0.03, "x"], ["OK", 0.03]]]
        bad_ping = [[["TIMEOUT", 3.0, "x"], ["TIMEOUT", 3.0]]]
        self.assertEqual(monitor.classify_ping_result(ok_ping), "ok")
        self.assertEqual(monitor.classify_ping_result(bad_ping), "blocked")
        self.assertEqual(monitor.classify_ping_result(None), "unknown")
        tcp_ok, tcp_bad = [{"address": "x", "time": 0.05}], [{"error": "Connection timed out"}]
        # ICMP отфильтрован, но TCP с одной ноды проходит — это не блокировка IP
        self.assertFalse(monitor.ru_ip_blocked(
            {"a": tcp_bad, "b": tcp_ok, "c": tcp_bad},
            {"a": bad_ping, "b": bad_ping, "c": bad_ping}))
        self.assertTrue(monitor.ru_ip_blocked(
            {"a": tcp_bad, "b": tcp_bad, "c": tcp_bad},
            {"a": bad_ping, "b": bad_ping, "c": bad_ping}))
        self.assertFalse(monitor.ru_ip_inconclusive({"a": tcp_ok}, {"a": bad_ping}))
        self.assertTrue(monitor.ru_ip_inconclusive({"a": tcp_bad, "b": None, "c": None}, None))

    def test_run_ru_check_tcp_url(self):
        seen = []
        def get(url):
            seen.append(url)
            return {"request_id": "r1"} if "check-tcp" in url else {"ru1": [{"address": "x", "time": 0.1}]}
        res = monitor.run_ru_check("1.2.3.4", 22, ["ru1"], http_get=get, sleeper=lambda s: None, kind="tcp")
        self.assertIn("check-tcp?host=1.2.3.4%3A22", seen[0])
        self.assertIn("ru1", res)


if __name__ == "__main__":
    unittest.main(verbosity=2)
