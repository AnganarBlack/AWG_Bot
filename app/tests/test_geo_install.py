# -*- coding: utf-8 -*-
"""GeoIP/флаг при добавлении сервера и автоустановка amnezia-awg2."""
import json
import os
import random
import sys
import time
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("AWGBOT_TOKEN", "0:фальшивый-токен-для-тестов")

import amnezia_install as ai
import amnezia_qr
import awgctl
import fixtures
import geoip
import servers
import test_servers as ts
from awgctl import AwgError


class TestGeo(unittest.TestCase):
    def test_flag(self):
        self.assertEqual(geoip.flag_emoji("NL"), "\U0001F1F3\U0001F1F1")
        self.assertEqual(geoip.flag_emoji("de"), "\U0001F1E9\U0001F1EA")
        for bad in ("", "N", "NLD", "1A", None):
            self.assertEqual(geoip.flag_emoji(bad), "")

    def test_ip_api_then_fallback(self):
        calls = []
        def gj(url, timeout):
            calls.append(url)
            if "ip-api" in url:
                return {"status": "success", "country": "Нидерланды", "countryCode": "NL"}
        r = geoip.lookup("8.8.4.4", get_json=gj)
        self.assertEqual((r["cc"], r["country"], r["ip"]), ("NL", "Нидерланды", "8.8.4.4"))
        self.assertEqual(len(calls), 1)

        def gj2(url, timeout):
            if "ip-api" in url:
                raise OSError("offline")
            return {"success": True, "country": "Germany", "country_code": "DE"}
        self.assertEqual(geoip.lookup("8.8.8.8", get_json=gj2)["cc"], "DE")

    def test_silent_failures(self):
        def boom(url, timeout):
            raise OSError("no net")
        self.assertIsNone(geoip.lookup("8.8.8.8", get_json=boom))
        called = []
        for host in ("10.0.0.1", "192.168.1.1", "127.0.0.1", "203.0.113.7", "не-хост..."):
            self.assertIsNone(geoip.lookup(host, get_json=lambda u, t: called.append(u)))
        self.assertEqual(called, [])          # частные адреса — без запросов
        self.assertIsNone(geoip.lookup("8.8.8.8", get_json=lambda u, t: {"status": "fail"}))


class InstallConn:
    """Чистый сервер: docker нет, потом есть; контейнера нет, потом есть."""
    def __init__(self, root=True, docker=False, container=False):
        self.cmds, self.root, self.docker, self.container = [], root, docker, container

    def run(self, cmd, stdin=None, timeout=60):
        self.cmds.append((cmd, stdin))
        if cmd.startswith("echo uid="):
            return ("uid=%d docker=%d python3=1 daemon=%d container=%s" % (
                0 if self.root else 1000, self.docker, self.docker,
                "true" if self.container else "absent")), "", 0
        if cmd == "sh -s":
            self.docker = True
            return "DOCKER_OK", "", 0
        if cmd.startswith("ss -Hlun"):
            return "UNCONN 0 0 0.0.0.0:41000 0.0.0.0:*\n", "", 0
        if cmd.startswith("docker run"):
            self.container = True
            self.port = int(cmd.split("-p ")[1].split(":")[0])
        if "bash -s" in cmd:
            return "CONFIGURED\n", "", 0
        if "listen-port" in cmd:
            return "LISTEN=%d\n" % self.port, "", 0
        return "", "", 0


class TestInstaller(unittest.TestCase):
    def test_vars_and_script(self):
        v = ai.gen_params(43210, random.Random(1), keygen=lambda: "HPK=")
        conf = ai.replace_vars(ai.CONFIGURE, v)
        self.assertNotIn("$JUNK", conf)
        self.assertIn("ListenPort = 43210", conf)
        self.assertIn("HeaderProtectionKey = HPK=", conf)
        self.assertIn("Address = 10.8.1.0/24", conf)
        self.assertIn("$(awg genkey)", conf)             # ключ сервера рождается в контейнере
        self.assertIn(int(v["$JUNK_PACKET_COUNT"]), (4, 5, 6))
        st = ai.replace_vars(ai.START_SH, v)
        self.assertIn("-s 10.8.1.0/24 -o eth0 -j MASQUERADE", st)
        self.assertIn("FROM amneziavpn/amneziawg-go:latest", ai.DOCKERFILE)
        k = ai.gen_key(lambda n: bytes([255] * n))
        raw = __import__("base64").b64decode(k)
        self.assertEqual((len(raw), raw[0] & 7, raw[31] & 0xC0), (32, 0, 0x40))

    def test_ports(self):
        self.assertEqual(ai.used_udp_ports("UNCONN 0 0 0.0.0.0:41000 0.0.0.0:*\n"), {41000})
        for _ in range(50):
            p = ai.pick_port({41000})
            self.assertTrue(30000 <= p <= 55000 and p != 41000)

    def test_install_blank_server(self):
        c = InstallConn()
        undo, said = [], []
        res = ai.install(c, said.append, undo, rng=random.Random(3), keygen=lambda: "HPK=")
        self.assertTrue(res["created"] and res["docker_installed"])
        self.assertTrue(30000 <= res["port"] <= 55000)
        self.assertEqual(undo, ["docker rm -f amnezia-awg2"])
        run = [x for x, _ in c.cmds if x.startswith("docker run")][0]
        for flag in ("--restart always", "--privileged", "NET_ADMIN", "SYS_MODULE",
                     "%d:%d/udp" % (res["port"], res["port"]), "--name amnezia-awg2 amnezia-awg2"):
            self.assertIn(flag, run)
        self.assertTrue(any("docker build --no-cache --pull -t amnezia-awg2" in x for x, _ in c.cmds))
        self.assertTrue(said)

    def test_existing_container_untouched_and_non_root(self):
        c = InstallConn(docker=True, container=True)
        res = ai.install(c)
        self.assertFalse(res["created"])
        self.assertFalse([x for x, _ in c.cmds if x.startswith("docker run") or "build" in x])
        with self.assertRaises(AwgError):
            ai.install(InstallConn(root=False))


class MissingConn(ts.FakeConn):
    def __init__(self, *a, docker=False, **kw):
        super().__init__(*a, **kw)
        self.has = docker

    def run(self, cmd, stdin=None, timeout=60):
        if cmd.startswith("command -v docker >/dev/null && command -v python3") and not self.has:
            self.cmds.append((cmd, stdin))
            return "", "", 1
        if cmd.startswith("command -v docker >/dev/null && echo d"):
            self.cmds.append((cmd, stdin))
            return "p\n", "", 0
        return super().run(cmd, stdin, timeout)


class TestAddNeedsInstall(ts.Base):
    def test_need_install_changes_nothing(self):
        servers.init_servers()
        with self.assertRaises(servers.NeedInstall) as cm:
            servers.add_server("203.0.113.7", ts.PASSWORD, "A", connect=lambda *a: MissingConn(*a))
        self.assertIn("amnezia-awg2", cm.exception.missing)
        self.assertIn("docker", cm.exception.missing)
        self.assertTrue(cm.exception.fingerprint.startswith("SHA256:"))
        cmds = "\n".join(c for c, _ in ts.FakeConn.instances[0].cmds)
        self.assertNotIn("authorized_keys", cmds)
        self.assertNotIn("s203_0_113_7", awgctl.TUNNELS)
        self.assertNotIn(ts.PASSWORD, self.all_files_text())

    def test_install_then_add_and_fp_pin(self):
        servers.init_servers()
        seen = []
        def installer(conn, say, undo, changes=None):
            conn.has = True
            seen.append(1)
            return {"port": 49778, "created": True}
        res = servers.add_server("203.0.113.7", ts.PASSWORD, "A", install=True, installer=installer,
                                 connect=lambda *a: MissingConn(*a))
        self.assertEqual(seen, [1])
        self.assertTrue(res["installed"]["created"])
        with self.assertRaises(AwgError):
            servers.add_server("203.0.113.8", ts.PASSWORD, "B", install=True, installer=installer,
                               expect_fp="SHA256:другой", connect=lambda *a: MissingConn(*a))
        self.assertNotIn("s203_0_113_8", awgctl.TUNNELS)

class TestBotFlows(ts.TestBotDialog):
    def kb_cbs(self):
        return [x.callback_data for row in self.kbs[-1].keyboard for x in row]

    def setUp(self):
        super().setUp()
        b = self.b
        self.kbs = []
        b.safe_edit = lambda chat, mid, text, kb: (self.edits.append(text), self.kbs.append(kb))
        self.geo_orig = geoip.lookup
        geoip.lookup = lambda host: {"cc": "NL", "country": "Нидерланды", "flag": "🇳🇱", "ip": host}
        self.cb = types.SimpleNamespace(id="1", from_user=types.SimpleNamespace(id=7))

    def tearDown(self):
        geoip.lookup = self.geo_orig
        super().tearDown()

    def test_geo_buttons(self):
        b = self.b
        b.route(self.cb, 7, 100, "srv_add")
        b.on_text(self.msg("203.0.113.79", 1))
        self.assertIn("srv_geoname", self.kb_cbs())
        b.route(self.cb, 7, 100, "srv_geoname")
        self.assertEqual(b.PENDING[7]["name"], "Нидерланды")
        self.assertIn("srv_flag:geo", self.kb_cbs())
        self.assertIn("(по IP)", [x.text for row in self.kbs[-1].keyboard for x in row][0])
        b.route(self.cb, 7, 100, "srv_flag:geo")
        self.assertEqual(b.PENDING[7]["flag"], "🇳🇱")
        self.assertEqual(b.PENDING[7]["what"], "srv_pass")

    def test_manual_flag_still_works(self):
        b = self.b
        b.route(self.cb, 7, 100, "srv_add")
        b.on_text(self.msg("203.0.113.79", 1))
        b.on_text(self.msg("Амстердам", 2))
        b.route(self.cb, 7, 100, "srv_flag:other")
        self.assertEqual(b.PENDING[7]["what"], "srv_flag")
        b.on_text(self.msg("🇩🇪", 3))
        self.assertEqual(b.PENDING[7]["flag"], "🇩🇪")

    def _need(self):
        b = self.b
        calls = []
        def fake_add(target, password, name, flag="", progress=None, **kw):
            calls.append(kw)
            if not kw.get("install"):
                raise servers.NeedInstall("203.0.113.79", "SHA256:fp", ["docker", "amnezia-awg2"])
            t = awgctl.Tunnel(key="s1", container="amnezia-awg2", iface="awg0", conf="/c", tool="awg",
                              port=40000, obfuscated=True, vpn_container="amnezia-awg2", vpn_proto="awg",
                              title="x", server=name, host="203.0.113.79", ssh="root@203.0.113.79")
            awgctl.TUNNELS[t.key] = t
            return {"tunnel": t, "fingerprint": "SHA256:fp", "key_type": "ssh-ed25519", "port": 40000,
                    "peers": 0, "key_added": True, "installed": {"created": True, "port": 40000}}
        servers.add_server = fake_add
        b.PENDING[7] = {"what": "srv_pass", "mid": 100, "at": time.time(), "target": "203.0.113.79",
                        "name": "NL", "flag": "🇳🇱"}
        b.on_text(self.msg(ts.PASSWORD, 4))
        return calls

    def test_install_confirm_flow(self):
        b = self.b
        calls = self._need()
        self.assertIn("не найден контейнер", self.edits[-1])
        cbs = self.kb_cbs()
        self.assertEqual(len([c for c in cbs if c.startswith("srv_inst:")]), 1)
        self.assertIn("srv_cancel", cbs)
        self.assertEqual(b.PENDING[7]["password"], ts.PASSWORD)    # только в памяти
        self.assertNotIn(ts.PASSWORD, json.dumps(b.STATE, ensure_ascii=False))
        b.route(self.cb, 7, 100, [c for c in cbs if c.startswith("srv_inst:")][0])
        self.assertTrue(calls[-1]["install"])
        self.assertEqual(calls[-1]["expect_fp"], "SHA256:fp")
        self.assertNotIn(7, b.PENDING)
        self.assertIn("установлен ботом", self.edits[-1])
        self.assertNotIn(ts.PASSWORD, "\n".join(self.edits))

    def test_cancel_text_and_expiry_forget_password(self):
        b = self.b
        self._need()
        p = b.PENDING[7]
        b.route(self.cb, 7, 100, "srv_cancel")
        self.assertNotIn(7, b.PENDING)
        self.assertNotIn("password", p)
        self._need()
        p = b.PENDING[7]
        b.on_text(self.msg("снова пароль", 9))
        self.assertIn(9, self.deleted)
        self.assertNotIn(7, b.PENDING)
        self.assertNotIn("password", p)
        self._need()
        p = b.PENDING[7]
        b._install_expired(7, "чужой", 7, 100)
        self.assertIn(7, b.PENDING)                         # чужой токен не трогает
        b._install_expired(7, p["tok"], 7, 100)
        self.assertNotIn(7, b.PENDING)
        self.assertNotIn("password", p)
        self.assertIn("истекло", self.edits[-1])
        b.route(self.cb, 7, 100, "srv_inst:%s" % p["tok"])  # старая кнопка
        self.assertIn("устарело", self.edits[-1])
