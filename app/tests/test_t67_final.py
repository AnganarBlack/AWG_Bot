# -*- coding: utf-8 -*-
"""T-67: совместимость со старыми servers.json/state.json (ключи ru_bypass, route),
динамический свой адрес, краевые случаи добавления удалённого сервера,
запись неудачных попыток в audit.log, новый текст add_local."""
import dataclasses
import glob
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("AWGBOT_TOKEN", "0:фальшивый-токен-для-тестов")

import awgctl
import fixtures
import servers
import test_servers as ts
from awgctl import AwgError

try:
    import bot as botmod
except ImportError:                          # telebot ставится в venv бота
    botmod = None

APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Собираем из кусков, чтобы сам файл теста не содержал личных адресов.
OLD_IPS = ("13.140." + "91.235", "31.59." + "45.17")


def audit_text():
    try:
        with open(awgctl.AUDIT_PATH, encoding="utf-8") as f:
            return f.read()
    except OSError:
        return ""


class AddBase(ts.Base):
    def setUp(self):
        super().setUp()
        self.saved_self = (servers.SELF_IP, servers.MAIN_IP)
        servers.SELF_IP = servers.MAIN_IP = ts.SELF
        servers.init_servers()

    def tearDown(self):
        servers.SELF_IP, servers.MAIN_IP = self.saved_self
        super().tearDown()


# --------------------------------------------------------------------------
# старые файлы с ключами ru_bypass / route
# --------------------------------------------------------------------------

class TestLegacyKeys(AddBase):
    def test_servers_json_with_ru_bypass_loads(self):
        raw = json.load(open(servers.servers_path()))
        for s in raw["servers"]:
            s["ru_bypass"] = s["key"] == "riga"
        raw["servers"].append(dict(raw["servers"][-1], key="ams", host="203.0.113.7",
                                   ssh="root@203.0.113.7", ru_bypass=True, route="ru"))
        json.dump(raw, open(servers.servers_path(), "w"))
        items = servers.init_servers()
        self.assertEqual([t.key for t in items], ["awg2", "riga", "ams"])
        self.assertEqual(set(awgctl.TUNNELS), {"awg2", "riga", "ams"})
        for t in items:
            self.assertFalse(hasattr(t, "ru_bypass"))
        self.assertEqual(awgctl.TUNNELS["ams"].host, "203.0.113.7")
        # после следующей записи устаревший ключ уходит, серверы остаются
        servers.save_servers(servers.load_servers())
        again = json.load(open(servers.servers_path()))
        self.assertEqual([s["key"] for s in again["servers"]], ["awg2", "riga", "ams"])
        self.assertFalse(any("ru_bypass" in s for s in again["servers"]))

    def test_tunnel_from_dict_ignores_unknown_keys(self):
        d = dataclasses.asdict(fixtures.PROD_TUNNELS["riga"])
        d.update(ru_bypass=True, route="all", something_else=1)
        t = servers.tunnel_from_dict(d)
        self.assertEqual(t.key, "riga")
        self.assertNotIn("ru_bypass", servers.tunnel_to_dict(t))

    @unittest.skipIf(botmod is None, "bot.py не импортируется")
    def test_state_clients_with_route_load_and_render(self):
        b = botmod
        path = os.path.join(self.d, "state.json")
        pub = "PEER0000000000000000000000000000000000000A="
        state = {"admins": [7], "clients": {
            pub: {"tunnel": "awg2", "name": "Телефон", "created": 1700000000, "route": "ru",
                  "priv": "x", "psk": "y", "server_pub": "z", "ip": "10.8.1.2"},
            "PEER0000000000000000000000000000000000000B=": {
                "tunnel": "awg2", "name": "Ноут", "created": 1700000001, "route": "all"}}}
        json.dump(state, open(path, "w"))
        loaded = b.load_json(path, {})
        self.assertEqual(loaded["clients"][pub]["route"], "ru")
        saved = (dict(b.STATE), b.find_peer, b.safe_edit)
        edits = []
        try:
            b.STATE.clear()
            b.STATE.update(loaded)
            b.find_peer = lambda tkey, short: {
                "pub": pub, "name": "Телефон", "ip": "10.8.1.2", "idle": 60, "rx": 1, "tx": 1,
                "in_runtime": True, "in_table": True}
            b.safe_edit = lambda chat, mid, text, kb: edits.append(text)
            b.render_peer(7, 1, "awg2", pub[:8])
            self.assertEqual(len(edits), 1)
            self.assertIn("Телефон", edits[0])
            self.assertNotIn("RU", edits[0])
            self.assertNotIn("Маршрут", edits[0])
            # перезапись состояния не падает и сохраняет запись
            old_path = b.STATE_PATH
            b.STATE_PATH = path
            try:
                b.save_state()
            finally:
                b.STATE_PATH = old_path
            self.assertIn(pub, json.load(open(path))["clients"])
        finally:
            b.STATE.clear()
            b.STATE.update(saved[0])
            b.find_peer, b.safe_edit = saved[1], saved[2]

    def test_ru_split_modules_gone(self):
        self.assertFalse(os.path.exists(os.path.join(APP_DIR, "ru_split.py")))
        self.assertFalse(os.path.exists(os.path.join(APP_DIR, "ru_cidrs_snapshot.txt")))
        self.assertFalse(hasattr(servers, "set_ru_bypass"))


# --------------------------------------------------------------------------
# свой адрес определяется сам
# --------------------------------------------------------------------------

class TestDynamicSelfIp(AddBase):
    def setUp(self):
        super().setUp()
        self.env = {k: os.environ.pop(k, None) for k in ("AWGBOT_MAIN_IP", "AWGBOT_HOST")}
        self.saved_host = (awgctl.HOST_NAME, awgctl.MAIN_IP)
        self.saved_checked = servers._SELF_CHECKED[0]

    def tearDown(self):
        for k, v in self.env.items():
            if v is not None:
                os.environ[k] = v
        awgctl.HOST_NAME, awgctl.MAIN_IP = self.saved_host
        servers._SELF_CHECKED[0] = self.saved_checked
        super().tearDown()

    def test_no_personal_ips_in_app_code(self):
        files = [p for p in glob.glob(os.path.join(APP_DIR, "**", "*"), recursive=True)
                 if os.path.isfile(p) and "__pycache__" not in p]
        self.assertTrue(any(p.endswith("awgctl.py") for p in files))
        hits = []
        for p in files:
            try:
                text = open(p, encoding="utf-8").read()
            except (UnicodeDecodeError, OSError):
                continue
            for ip in OLD_IPS:
                if ip in text:
                    hits.append(os.path.relpath(p, APP_DIR))
        self.assertEqual(hits, [])

    def test_builtin_host_not_hardcoded(self):
        self.assertEqual(awgctl.BUILTIN_TUNNELS["awg2"].host, "")
        src = open(os.path.join(APP_DIR, "awgctl.py"), encoding="utf-8").read()
        self.assertIn('HOST_NAME = os.environ.get("AWGBOT_HOST") or ""', src)

    def test_startup_detects_new_address_and_moves_local_server(self):
        raw = json.load(open(servers.servers_path()))
        raw["self_ip"] = "198.51.100.1"                     # записан прежний адрес
        for s in raw["servers"]:
            if s["key"] == "awg2":
                s["host"] = "198.51.100.1"
        json.dump(raw, open(servers.servers_path(), "w"))
        servers.init_servers()
        servers.SELF_IP = servers.MAIN_IP = ""
        awgctl.HOST_NAME = ""
        got = servers.ensure_self_ip(lambda: "198.51.100.77", refresh=True)
        self.assertEqual(got, "198.51.100.77")
        self.assertEqual(servers.SELF_IP, "198.51.100.77")
        self.assertEqual(awgctl.HOST_NAME, "198.51.100.77")
        self.assertEqual(awgctl.MAIN_IP, "198.51.100.77")
        raw = json.load(open(servers.servers_path()))
        self.assertEqual(raw["self_ip"], "198.51.100.77")
        local = [s for s in raw["servers"] if s["key"] == "awg2"][0]
        self.assertEqual(local["host"], "198.51.100.77")
        self.assertTrue(servers.is_self("198.51.100.77"))
        self.assertFalse(servers.is_self("198.51.100.1"))
        self.assertIn("SELF_IP changed 198.51.100.1 -> 198.51.100.77", audit_text())

    def test_offline_keeps_saved_address(self):
        raw = json.load(open(servers.servers_path()))
        raw["self_ip"] = "198.51.100.5"
        json.dump(raw, open(servers.servers_path(), "w"))
        servers.SELF_IP = servers.MAIN_IP = ""
        def boom():
            raise OSError("нет сети")
        self.assertEqual(servers.ensure_self_ip(boom, refresh=True), "198.51.100.5")
        self.assertTrue(servers.is_self("198.51.100.5"))

    def test_env_main_ip_wins(self):
        os.environ["AWGBOT_MAIN_IP"] = "198.51.100.9"
        servers.SELF_IP = servers.MAIN_IP = ""
        self.assertEqual(servers.ensure_self_ip(lambda: "198.51.100.77", refresh=True), "198.51.100.9")

    def test_local_endpoint_uses_detected_address(self):
        awgctl.HOST_NAME = "198.51.100.77"
        t = awgctl.BUILTIN_TUNNELS["awg2"]
        self.assertEqual(awgctl.host_of(t), "198.51.100.77")


# --------------------------------------------------------------------------
# краевые случаи удалённого сервера
# --------------------------------------------------------------------------

class EdgeConn(ts.FakeConn):
    """mode: clean — нет docker и python3; nocontainer — docker есть, контейнера нет;
    down — docker установлен, но не запущен; denied — нет прав на docker."""

    def __init__(self, *a, mode="clean", uid="0", start_ok=False, after_start="nocontainer", **kw):
        super().__init__(*a, **kw)
        self.mode, self.uid, self.start_ok, self.after_start = mode, uid, start_ok, after_start
        self.started = False

    def run(self, cmd, stdin=None, timeout=60):
        if cmd == "id -u":
            self.cmds.append((cmd, stdin))
            return self.uid + "\n", "", 0
        if cmd.startswith("command -v docker >/dev/null && command -v python3"):
            self.cmds.append((cmd, stdin))
            return ("", "", 1) if self.mode == "clean" else ("", "", 0)
        if cmd.startswith("command -v docker >/dev/null && echo d"):
            self.cmds.append((cmd, stdin))
            return "", "", 0                                   # нет ни docker, ни python3
        if "systemctl start docker" in cmd:
            self.cmds.append((cmd, stdin))
            if not self.start_ok:
                return "", "Cannot connect to the Docker daemon at unix:///var/run/docker.sock.", 1
            self.started = True
            if self.after_start == "running":
                return "true\n", "", 0
            return "", "Error: No such object: amnezia-awg2", 1
        if "State.Running" in cmd and not self.started:
            if self.mode == "nocontainer":
                self.cmds.append((cmd, stdin))
                return "", "Error: No such object: amnezia-awg2", 1
            if self.mode == "down":
                self.cmds.append((cmd, stdin))
                return "", "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?", 1
            if self.mode == "denied":
                self.cmds.append((cmd, stdin))
                return "", "permission denied while trying to connect to the Docker daemon socket", 1
        return super().run(cmd, stdin, timeout)


class TestRemoteEdgeCases(AddBase):
    def add(self, conn):
        return servers.add_server("203.0.113.7", ts.PASSWORD, "Амстердам", "🇳🇱",
                                  connect=conn)

    def assert_untouched(self):
        cmds = "\n".join(c for c, _ in ts.FakeConn.instances[-1].cmds)
        self.assertNotIn("authorized_keys", cmds)
        self.assertNotIn("s203_0_113_7", awgctl.TUNNELS)

    def test_clean_vps_needs_install(self):
        with self.assertRaises(servers.NeedInstall) as cm:
            self.add(lambda *a: EdgeConn(*a, mode="clean"))
        self.assertIn("docker", cm.exception.missing)
        self.assertIn("python3", cm.exception.missing)
        self.assertIn("amnezia-awg2", cm.exception.missing)
        self.assert_untouched()
        self.assertIn("SERVER ADD NEEDS INSTALL 203.0.113.7", audit_text())

    def test_docker_running_without_container_needs_install(self):
        with self.assertRaises(servers.NeedInstall) as cm:
            self.add(lambda *a: EdgeConn(*a, mode="nocontainer"))
        self.assertEqual(cm.exception.missing, ["amnezia-awg2"])
        self.assert_untouched()

    def test_docker_stopped_root_starts_it_then_needs_install(self):
        holder = {}
        def mk(*a):
            holder["c"] = EdgeConn(*a, mode="down", uid="0", start_ok=True, after_start="nocontainer")
            return holder["c"]
        with self.assertRaises(servers.NeedInstall) as cm:
            self.add(mk)
        self.assertTrue(holder["c"].started)
        self.assertIn("amnezia-awg2", cm.exception.missing)
        self.assertTrue(any("systemctl start docker" in c for c, _ in holder["c"].cmds))

    def test_docker_stopped_root_starts_it_and_container_runs(self):
        res = self.add(lambda *a: EdgeConn(*a, mode="down", uid="0", start_ok=True, after_start="running"))
        self.assertEqual(res["tunnel"].host, "203.0.113.7")
        self.assertIn(res["tunnel"].key, awgctl.TUNNELS)

    def test_docker_stopped_root_cannot_start_reports_clearly(self):
        with self.assertRaises(AwgError) as cm:
            self.add(lambda *a: EdgeConn(*a, mode="down", uid="0", start_ok=False))
        msg = str(cm.exception)
        self.assertNotIsInstance(cm.exception, servers.NeedInstall)
        self.assertIn("не запущен", msg)
        self.assertIn("systemctl start docker", msg)
        self.assertNotIn("Нет контейнера", msg)
        self.assert_untouched()

    def test_docker_stopped_non_root_requires_root(self):
        with self.assertRaises(AwgError) as cm:
            self.add(lambda *a: EdgeConn(*a, mode="down", uid="1000"))
        msg = str(cm.exception)
        self.assertIn("root", msg)
        self.assertNotIn("Нет контейнера", msg)
        self.assert_untouched()

    def test_permission_denied_requires_root(self):
        with self.assertRaises(AwgError) as cm:
            self.add(lambda *a: EdgeConn(*a, mode="denied", uid="1000"))
        msg = str(cm.exception)
        self.assertNotIsInstance(cm.exception, servers.NeedInstall)
        self.assertIn("root", msg)
        self.assertIn("Нет прав на docker", msg)
        self.assertNotIn("Нет контейнера", msg)
        self.assert_untouched()

    def test_non_root_without_container_requires_root(self):
        with self.assertRaises(AwgError) as cm:
            self.add(lambda *a: EdgeConn(*a, mode="nocontainer", uid="1000"))
        self.assertIn("не под root", str(cm.exception))
        self.assertNotIn("Нет контейнера", str(cm.exception))

    def test_non_root_clean_requires_root(self):
        with self.assertRaises(AwgError) as cm:
            self.add(lambda *a: EdgeConn(*a, mode="clean", uid="1000"))
        self.assertNotIsInstance(cm.exception, servers.NeedInstall)
        self.assertIn("root", str(cm.exception))


# --------------------------------------------------------------------------
# audit.log
# --------------------------------------------------------------------------

class TestAuditFailures(AddBase):
    def test_failed_remote_connection_logged_without_password(self):
        def refuse(*a):
            raise AwgError("Пароль не подошёл")
        with self.assertRaises(AwgError):
            servers.add_server("admin@203.0.113.7:2222", ts.PASSWORD, "A", connect=refuse)
        log = audit_text()
        self.assertIn("SERVER ADD CONNECT FAILED admin@203.0.113.7:2222: Пароль не подошёл", log)
        self.assertNotIn(ts.PASSWORD, log)
        self.assertNotIn(ts.PASSWORD, self.all_files_text())

    def test_network_error_logged_by_class_only(self):
        class WeirdError(Exception):
            pass
        def boom(host, port, user, password):
            raise WeirdError("secret=" + password)
        with self.assertRaises(AwgError) as cm:
            servers.add_server("203.0.113.7", ts.PASSWORD, "A", connect=boom)
        self.assertIn("WeirdError", str(cm.exception))
        log = audit_text()
        self.assertIn("SERVER ADD CONNECT FAILED root@203.0.113.7:22: WeirdError", log)
        self.assertNotIn(ts.PASSWORD, self.all_files_text())

    def test_failed_update_connection_logged(self):
        def refuse(*a):
            raise AwgError("Пароль не подошёл")
        with self.assertRaises(AwgError):
            servers.add_server("203.0.113.7", ts.PASSWORD, "A", connect=refuse, update=True)
        self.assertIn("SERVER UPDATE CONNECT FAILED", audit_text())

    def test_failed_add_local_logged(self):
        servers.remove_server({"clients": {}}, "awg2")
        with self.assertRaises(AwgError):
            servers.add_local("Ф", state_fn=lambda c: ("absent", ""))
        log = audit_text()
        self.assertIn("SERVER ADD LOCAL FAILED", log)
        self.assertIn("AmneziaWG на нём не установлен", log)
        self.assertNotIn("<code>", log.split("SERVER ADD LOCAL FAILED")[-1])
        self.assertEqual(list(awgctl.TUNNELS), ["riga"])


# --------------------------------------------------------------------------
# текст add_local
# --------------------------------------------------------------------------

class TestAddLocalMessage(AddBase):
    def test_absent_message_no_longer_old_stub(self):
        servers.remove_server({"clients": {}}, "awg2")
        with self.assertRaises(AwgError) as cm:
            servers.add_local("Ф", state_fn=lambda c: ("absent", ""))
        msg = str(cm.exception)
        self.assertNotIn("Сначала поставь его приложением AmneziaVPN", msg)
        self.assertIn("собственный сервер бота", msg)
        self.assertIn("только для удалённых серверов", msg)
        src = open(os.path.join(APP_DIR, "servers.py"), encoding="utf-8").read()
        self.assertNotIn("Сначала поставь его приложением AmneziaVPN", src)


if __name__ == "__main__":
    unittest.main()
