# -*- coding: utf-8 -*-
"""Меню 07.12.2026: «Создать конфиг» без лишнего текста; «Все конфиги» → сервер →
конфиги / активные / молчащие / целостность; Мониторинг, Бэкапы, Серверы, Доступ — в «Настройках».
Плюс T-34: бот знает свой IP и добавляет сам себя как локальный сервер без SSH."""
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
import servers
import test_servers as ts
import test_uninstall as tu
from awgctl import AwgError

SELF = fixtures.PROD_HOST_NAME


class UIBase(ts.Base):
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
        servers.init_servers()
        self.edits, self.menus = [], []
        self.orig = (b.safe_edit, b.is_admin, b.is_owner, b.save_state, b.notify_admins,
                     b.bot.answer_callback_query, b.show_menu, awgctl.listen_port)
        b.safe_edit = lambda chat, mid, text, kb: self.edits.append((text, kb))
        b.show_menu = lambda *a, **k: self.menus.append(a)
        b.is_admin = lambda uid: True
        b.is_owner = lambda uid: uid == 7
        b.save_state = lambda: None
        b.notify_admins = lambda *a, **k: None
        b.bot.answer_callback_query = lambda *a, **k: None
        awgctl.listen_port = lambda t: t.port
        self.saved_read = awgctl.read_file
        awgctl.read_file = lambda t, path: fixtures.AWG2_CONF       # у обоих серверов HeaderProtectionKey/RandomTrailers
        self.cb = types.SimpleNamespace(id="1", from_user=types.SimpleNamespace(id=7))
        self.saved_clients = dict(b.STATE.get("clients", {}))
        b.STATE["clients"] = {}

    def tearDown(self):
        b = self.b
        (b.safe_edit, b.is_admin, b.is_owner, b.save_state, b.notify_admins,
         b.bot.answer_callback_query, b.show_menu, awgctl.listen_port) = self.orig
        awgctl.read_file = self.saved_read
        b.STATE["clients"] = self.saved_clients
        super().tearDown()

    def go(self, data, uid=7):
        self.cb = types.SimpleNamespace(id="1", from_user=types.SimpleNamespace(id=uid))
        self.b.route(self.cb, 7, 100, data)
        return self.edits[-1] if self.edits else None

    @staticmethod
    def btns(kb):
        return [(x.text, x.callback_data) for row in kb.keyboard for x in row]


class TestMenus(UIBase):
    def test_main_menu_is_three_buttons(self):
        self.assertEqual(self.btns(self.b.main_menu(7)),
                         [("➕ Создать конфиг", "new"), ("📋 Все конфиги", "cfg"), ("⚙️ Настройки", "set")])

    def test_new_config_screen_only_names_ports_and_real_peculiarity(self):
        text, kb = self.go("new")
        self.assertEqual(text, "➕ <b>Новый конфиг</b>")
        labels = [t for t, cb in self.btns(kb) if cb.startswith("new_t:")]
        self.assertEqual(labels[0], "⭐ 🇫🇮 Финляндия · 49778 · только AmneziaVPN")
        self.assertEqual(labels[1], "🇱🇻 Рига · 49778 · только AmneziaVPN")
        # у сервера без HeaderProtectionKey/RandomTrailers никакой пометки нет
        awgctl.read_file = lambda t, path: "[Interface]\nListenPort = 51820\nJc = 4\n"
        _, kb = self.go("new")
        self.assertEqual([t for t, cb in self.btns(kb) if cb.startswith("new_t:")][1], "🇱🇻 Рига · 51820")

    def test_all_configs_asks_server_first(self):
        text, kb = self.go("cfg")
        b = self.btns(kb)
        self.assertEqual(b[0], ("⭐ 🇫🇮 Финляндия", "cs:awg2"))
        self.assertEqual(b[1], ("🇱🇻 Рига", "cs:riga"))
        self.assertEqual(b[-1], ("🏠 В меню", "home"))
        self.assertFalse([cb for _, cb in b if cb.startswith("list:")])

    def test_server_screen_has_all_four_and_back_to_picker(self):
        text, kb = self.go("cs:riga")
        self.assertEqual(self.btns(kb), [
            ("📋 Все конфиги", "list:all:riga:0"), ("🟢 Активные", "list:live:riga:0"),
            ("🧹 Не подключались 2 недели", "stale:riga:0"), ("🩺 Проверка целостности", "health:riga"),
            ("◀ Серверы", "cfg"), ("🏠 В меню", "home")])

    def test_single_server_skips_picker_and_back_goes_home(self):
        servers.remove_server({"clients": {}}, "awg2")
        text, kb = self.go("cfg")
        cbs = [cb for _, cb in self.btns(kb)]
        self.assertIn("list:all:riga:0", cbs)
        self.assertEqual(self.btns(kb)[-2], ("◀ Меню", "home"))

    def test_list_and_stale_back_to_server_not_to_other_server(self):
        awgctl.list_clients = lambda tkey: []
        _, kb = self.go("list:all:riga:0")
        self.assertIn(("◀ К серверу", "cs:riga"), self.btns(kb))
        self.assertFalse([t for t, _ in self.btns(kb) if t.startswith("🔀")])
        self.assertFalse([t for t, _ in self.btns(kb) if "NewIP" in t or "Не перешли" in t])
        orig = self.b.stale_candidates
        self.b.stale_candidates = lambda tkey: []
        try:
            _, kb = self.go("stale:riga:0")
        finally:
            self.b.stale_candidates = orig
        self.assertIn(("◀ К серверу", "cs:riga"), self.btns(kb))

    def test_integrity_is_per_server(self):
        called = []
        saved = awgctl.integrity
        awgctl.integrity = lambda k: called.append(k) or {
            "title": "t", "file": 1, "runtime": 1, "table": 1, "ok": True,
            "file_not_runtime": [], "runtime_not_file": [], "file_not_table": []}
        try:
            text, kb = self.go("health:riga")
        finally:
            awgctl.integrity = saved
        self.assertEqual(called, ["riga"])
        self.assertIn(("◀ К серверу", "cs:riga"), self.btns(kb))

    def test_settings_owner_and_plain_admin(self):
        text, kb = self.go("set")
        self.assertEqual([cb for _, cb in self.btns(kb)], ["backups", "mon", "srv", "access", "home"])
        text, kb = self.go("set", uid=8)
        self.assertEqual([cb for _, cb in self.btns(kb)], ["backups", "home"])

    def test_settings_children_go_back_to_settings(self):
        for data in ("backups", "mon", "srv", "access"):
            text, kb = self.go(data)
            self.assertIn(("◀ Настройки", "set"), self.btns(kb), data)

    def test_owner_only_screens_still_refuse_plain_admin(self):
        before = len(self.edits)
        self.go("srv", uid=8)
        self.go("mon", uid=8)
        self.go("access", uid=8)
        self.assertEqual(len(self.edits), before)

    def test_old_buttons_land_gracefully(self):
        awgctl.list_clients = lambda tkey: []
        self.go("list:new:awg2:0")                       # прежний фильтр — просто список
        self.go("list:old:riga:0")
        self.assertIn("Все конфиги", self.edits[-1][0])
        self.go("health")                                # прежняя «Проверка целостности» без сервера
        self.go("somethingold:1:2")
        self.assertEqual(len(self.menus), 2)             # оба раза — главное меню
        self.go("list:all:gone:0") if False else None


class TestSelfIp(UIBase):
    def setUp(self):
        super().setUp()
        self.saved_env = os.environ.pop("AWGBOT_MAIN_IP", None)
        self.saved_ip = (servers.SELF_IP, servers.MAIN_IP)
        servers.SELF_IP = servers.MAIN_IP = ""
        # свой адрес, записанный прежними тестами в процессе, сюда не наследуем
        try:
            raw = self.raw()
            raw.pop("self_ip", None)
            with open(servers.servers_path(), "w", encoding="utf-8") as f:
                json.dump(raw, f)
        except OSError:
            pass

    def tearDown(self):
        servers.SELF_IP, servers.MAIN_IP = self.saved_ip
        os.environ.pop("AWGBOT_MAIN_IP", None)
        if self.saved_env is not None:
            os.environ["AWGBOT_MAIN_IP"] = self.saved_env
        super().tearDown()

    def raw(self):
        return json.load(open(servers.servers_path()))

    def test_detected_once_and_persisted(self):
        servers.MAIN_IP = ""
        calls = []
        self.assertEqual(servers.ensure_self_ip(lambda: calls.append(1) or "198.18.7.7"), "198.18.7.7")
        self.assertEqual(self.raw()["self_ip"], "198.18.7.7")
        self.assertEqual(servers.MAIN_IP, "198.18.7.7")
        servers.SELF_IP, servers.MAIN_IP = "", ""
        self.assertEqual(servers.ensure_self_ip(lambda: calls.append(2) or "9.9.9.9"), "198.18.7.7")
        self.assertEqual(calls, [1])                       # во второй раз сеть не нужна

    def test_env_overrides_and_is_remembered(self):
        servers.ensure_self_ip(lambda: "198.18.7.7")
        os.environ["AWGBOT_MAIN_IP"] = "203.0.113.99"
        self.assertEqual(servers.ensure_self_ip(lambda: "1.1.1.1"), "203.0.113.99")
        self.assertEqual(self.raw()["self_ip"], "203.0.113.99")
        self.assertEqual(servers.MAIN_IP, "203.0.113.99")

    def test_bad_detection_is_ignored_and_survives_save(self):
        servers.MAIN_IP = ""
        self.assertEqual(servers.ensure_self_ip(lambda: "<html>"), "")
        self.assertNotIn("self_ip", self.raw())
        servers.ensure_self_ip(lambda: "198.18.7.7")
        servers.save_servers(servers.load_servers())      # любая правка списка не теряет адрес
        self.assertEqual(self.raw()["self_ip"], "198.18.7.7")

    def test_is_self(self):
        servers.SELF_IP = "198.18.7.7"
        servers.MAIN_IP = "198.18.7.7"
        for h in ("198.18.7.7", "127.0.0.1", "127.1.2.3", "172.17.0.1"):
            self.assertTrue(servers.is_self(h), h)
        self.assertFalse(servers.is_self("198.51.100.20"))
        self.assertFalse(servers.is_self("8.8.8.8"))

    def test_gateway_is_self(self):
        orig = servers.docker_gateway
        servers.docker_gateway = lambda: "172.20.0.1"
        try:
            self.assertTrue(servers.is_self("172.20.0.1"))
        finally:
            servers.docker_gateway = orig

    def test_old_ssh_add_refuses_own_address(self):
        servers.SELF_IP = SELF
        with self.assertRaises(AwgError):
            servers.add_server(SELF, "pw", "x", connect=lambda *a: ts.FakeConn(*a))


class TestAddLocal(UIBase):
    def setUp(self):
        super().setUp()
        self.saved_local = (awgctl.dexec, servers.SELF_IP)
        self.dexec = []
        awgctl.dexec = lambda c, cmd, stdin=None, check=True: (self.dexec.append(cmd) or fixtures.AWG2_CONF, "", 0)
        servers.SELF_IP = SELF
        self.rexec_calls.clear()

    def tearDown(self):
        awgctl.dexec, servers.SELF_IP = self.saved_local
        super().tearDown()

    def removed_finland(self):
        servers.remove_server({"clients": {}}, "awg2")
        self.assertEqual(list(awgctl.TUNNELS), ["riga"])

    def test_registers_as_local_awg2_without_ssh(self):
        self.removed_finland()
        res = servers.add_local("Финляндия", "🇫🇮", state_fn=lambda c: ("running", ""))
        t = res["tunnel"]
        self.assertEqual((t.key, t.ssh, t.port), ("awg2", "", 49778))
        self.assertEqual(res["peers"], 4)
        self.assertFalse(awgctl.is_remote(t))
        self.assertEqual(awgctl.default_key(), "riga")           # default уже был — не трогаем
        raw = json.load(open(servers.servers_path()))
        self.assertEqual([s["key"] for s in raw["servers"]], ["riga", "awg2"])
        self.assertEqual(self.rexec_calls, [])                     # SSH не трогали
        self.assertEqual(len(ts.FakeConn.instances), 0)            # пароль не нужен

    def test_default_set_when_none(self):
        servers.remove_server({"clients": {}}, "riga")
        servers.save_servers([], "")                               # совсем пусто невозможно, но default тогда не записан
        awgctl.TUNNELS.clear()
        servers.add_local("Я", state_fn=lambda c: ("running", ""))
        self.assertEqual(awgctl.default_key(), "awg2")

    def test_clear_messages(self):
        self.removed_finland()
        for st, word in (("absent", "нет контейнера"), ("stopped", "не запущен"), ("nodocker", "docker")):
            with self.assertRaises(AwgError) as cm:
                servers.add_local("Ф", state_fn=lambda c, st=st: (st, "boom"))
            self.assertIn(word, str(cm.exception))
        self.assertEqual(list(awgctl.TUNNELS), ["riga"])           # ничего не добавилось

    def test_second_local_refused(self):
        with self.assertRaises(AwgError):
            servers.add_local("Ф", state_fn=lambda c: ("running", ""))

    def test_readd_after_removal_restores_clients(self):
        st = {"clients": {"PUBF": {"tunnel": "awg2", "name": "Ф"}}}
        servers.remove_server(st, "awg2")
        self.assertNotIn("PUBF", st["clients"])
        b = self.b
        saved = servers.local_container_state
        servers.local_container_state = lambda c=None: ("running", "")
        b.STATE["clients"] = {}
        try:
            b.add_local_server(7, 1, 2, "Финляндия", "🇫🇮")
        finally:
            servers.local_container_state = saved
        self.assertIn("awg2", awgctl.TUNNELS)
        self.assertIn("PUBF", b.STATE["clients"])
        self.assertIn("добавлен как локальный", self.edits[-1][0])

    def test_dialog_own_ip_skips_password(self):
        self.removed_finland()
        b = self.b
        saved = servers.local_container_state
        servers.local_container_state = lambda c=None: ("running", "")
        m = types.SimpleNamespace(text=SELF, from_user=types.SimpleNamespace(id=7), message_id=5,
                                  chat=types.SimpleNamespace(id=7))
        b.bot.reply_to = lambda *a, **k: self.fail("ошибка диалога: %r" % (a,))
        try:
            p = {"what": "srv_host", "mid": 100, "at": __import__("time").time()}
            b.server_dialog(m, p)
            self.assertEqual(p["what"], "srv_name")
            self.assertTrue(p["local"])
            self.assertIn("SSH и пароль не нужны", self.edits[-1][0])
            m.text = "Финляндия"; b.server_dialog(m, p)
            m.text = "🇫🇮"; b.server_dialog(m, p)
        finally:
            servers.local_container_state = saved
            b.PENDING.pop(7, None)
        self.assertIn("awg2", awgctl.TUNNELS)
        self.assertEqual(len(ts.FakeConn.instances), 0)

    def test_dialog_existing_local_is_refused(self):
        b = self.b
        m = types.SimpleNamespace(text=SELF, from_user=types.SimpleNamespace(id=7), message_id=5,
                                  chat=types.SimpleNamespace(id=7))
        replies = []
        orig = b.bot.reply_to
        b.bot.reply_to = lambda msg, text, **k: replies.append(text)
        try:
            b.server_dialog(m, {"what": "srv_host", "mid": 100, "at": __import__("time").time()})
        finally:
            b.bot.reply_to = orig
            b.PENDING.pop(7, None)
        self.assertIn("уже в боте", replies[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)
