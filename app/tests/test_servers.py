# -*- coding: utf-8 -*-
"""servers.json, «➕ Добавить сервер» и «➖ Удалить сервер». SSH подменяется."""
import json
import os
import shutil
import sys
import tempfile
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("AWGBOT_TOKEN", "0:фальшивый-токен-для-тестов")

import awgctl
import fixtures
import servers
from awgctl import AwgError

REPO_WRAPPER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "remote", "awgbot-remote")
PASSWORD = "S3cr3t-Пароль-не-светить"
PUB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK54/4yrAOGjchsEfbOJsnfbzXCz51H+3/hU3qi2YOzX awgbot@hell-to-riga"
HOSTKEY = "AAAAC3NzaC1lZDI1NTE5AAAAIBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"


class FakeConn:
    """Сервер «по паролю»: запоминает команды, отвечает как настоящий."""
    instances = []

    def __init__(self, host, port, user, password, present=False, fail_on=None):
        self.args = (host, port, user)
        self.password_seen = password
        self.key_type, self.key_b64 = "ssh-ed25519", HOSTKEY
        self.cmds, self.present, self.fail_on, self.closed = [], present, fail_on, False
        FakeConn.instances.append(self)

    def run(self, cmd, stdin=None, timeout=60):
        self.cmds.append((cmd, stdin))
        if self.fail_on and self.fail_on in cmd:
            return "", "boom", 1
        if "State.Running" in cmd:
            return "true\n", "", 0
        if "echo existed" in cmd:
            return "new\n", "", 0
        if "grep -qF" in cmd:
            return ("present\n" if self.present else "added\n"), "", 0
        return "", "", 0

    def close(self):
        self.closed = True


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.saved = {k: getattr(awgctl, k) for k in
                      ("BASE", "SSH_DIR", "SSH_KEY", "SSH_KNOWN_HOSTS", "DISABLED_PATH",
                       "LASTSEEN_PATH", "AUDIT_PATH", "rexec")}
        self.tunnels = dict(awgctl.TUNNELS)
        awgctl.BASE = self.d
        awgctl.SSH_DIR = os.path.join(self.d, "ssh")
        awgctl.SSH_KEY = os.path.join(awgctl.SSH_DIR, "id_ed25519")
        awgctl.SSH_KNOWN_HOSTS = os.path.join(awgctl.SSH_DIR, "known_hosts")
        awgctl.DISABLED_PATH = os.path.join(self.d, "disabled.json")
        awgctl.LASTSEEN_PATH = os.path.join(self.d, "lastseen.json")
        awgctl.AUDIT_PATH = os.path.join(self.d, "audit.log")
        os.makedirs(awgctl.SSH_DIR)
        with open(awgctl.SSH_KEY + ".pub", "w") as f:
            f.write(PUB + "\n")
        with open(awgctl.SSH_KNOWN_HOSTS, "w") as f:
            f.write("198.51.100.20 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIRIGA\n")
        os.environ["AWGBOT_WRAPPER"] = REPO_WRAPPER
        awgctl.TUNNELS.clear()
        awgctl.TUNNELS.update(fixtures.PROD_TUNNELS)
        self.saved_prod = {
            "HOST_NAME": awgctl.HOST_NAME,
            "MAIN_IP": awgctl.MAIN_IP,
            "BUILTIN_TUNNELS": awgctl.BUILTIN_TUNNELS,
            "servers.MAIN_IP": servers.MAIN_IP,
            "servers.DEFAULTS": servers.DEFAULTS,
        }
        awgctl.HOST_NAME = fixtures.PROD_HOST_NAME
        awgctl.MAIN_IP = fixtures.PROD_HOST_NAME
        awgctl.BUILTIN_TUNNELS = dict(fixtures.PROD_TUNNELS)
        servers.MAIN_IP = fixtures.PROD_HOST_NAME
        servers.DEFAULTS = awgctl.BUILTIN_TUNNELS
        self.rexec_calls = []
        def rexec(t, op, stdin=None, check=True):
            self.rexec_calls.append((t, op))
            if op.startswith("exec cat"):
                return fixtures.AWG2_CONF, "", 0
            if op.startswith("revoke"):
                return "revoked 1\n", "", 0
            return "[]", "", 0
        awgctl.rexec = rexec
        FakeConn.instances = []

    def tearDown(self):
        for k, v in self.saved.items():
            setattr(awgctl, k, v)
        if getattr(self, "saved_prod", None):
            awgctl.HOST_NAME = self.saved_prod["HOST_NAME"]
            awgctl.MAIN_IP = self.saved_prod["MAIN_IP"]
            awgctl.BUILTIN_TUNNELS = self.saved_prod["BUILTIN_TUNNELS"]
            servers.MAIN_IP = self.saved_prod["servers.MAIN_IP"]
            servers.DEFAULTS = self.saved_prod["servers.DEFAULTS"]
        awgctl.TUNNELS.clear()
        awgctl.TUNNELS.update(self.tunnels)
        os.environ.pop("AWGBOT_WRAPPER", None)
        shutil.rmtree(self.d, ignore_errors=True)

    def all_files_text(self):
        out = []
        for root, _, files in os.walk(self.d):
            for f in files:
                with open(os.path.join(root, f), encoding="utf-8", errors="replace") as fh:
                    out.append(fh.read())
        return "\n".join(out)


class TestMigration(Base):
    def test_seed_from_builtin(self):
        items = servers.init_servers()
        self.assertEqual([t.key for t in items], ["awg2", "riga"])
        raw = json.load(open(servers.servers_path()))
        self.assertEqual([s["key"] for s in raw["servers"]], ["awg2", "riga"])
        riga = awgctl.TUNNELS["riga"]
        self.assertEqual(riga.known_hosts, "known_hosts.riga")
        self.assertIn("198.51.100.20", open(os.path.join(awgctl.SSH_DIR, "known_hosts.riga")).read())
        self.assertEqual(oct(os.stat(servers.servers_path()).st_mode & 0o777), "0o600")
        # ssh бота смотрит в свой known_hosts сервера
        argv = awgctl._ssh_argv(riga)
        self.assertIn("UserKnownHostsFile=%s" % os.path.join(awgctl.SSH_DIR, "known_hosts.riga"), argv)

    def test_existing_file_wins_and_awg2_is_not_recreated(self):
        servers.save_servers([fixtures.PROD_TUNNELS["riga"]])       # Финляндию убрали
        items = servers.init_servers()
        self.assertEqual([t.key for t in items], ["riga"])
        self.assertEqual(set(awgctl.TUNNELS), {"riga"})
        self.assertEqual(awgctl.default_key(), "riga")
        self.assertEqual(servers.load_default(), "riga")

    def test_default_migration_for_old_file(self):
        servers.init_servers()
        raw = json.load(open(servers.servers_path()))
        self.assertEqual(raw["default"], "awg2")
        raw.pop("default")                                           # файл прежнего формата
        json.dump(raw, open(servers.servers_path(), "w"))
        servers.init_servers()
        self.assertEqual(servers.load_default(), "awg2")
        self.assertEqual(awgctl.default_key(), "awg2")

    def test_finland_can_be_removed_but_not_the_last_server(self):
        servers.init_servers()
        res = servers.remove_server({"clients": {}}, "awg2")
        self.assertTrue(res["local"])
        self.assertEqual(res["default"], "riga")
        self.assertNotIn("awg2", awgctl.TUNNELS)
        self.assertFalse([c for c in self.rexec_calls if c[1].startswith("revoke")])   # у локального ключа нет
        with self.assertRaises(AwgError):
            servers.remove_server({"clients": {}}, "riga")
        self.assertIn("riga", awgctl.TUNNELS)


class TestAdd(Base):
    def add(self, **kw):
        conn_kw = kw.pop("conn_kw", {})
        return servers.add_server("203.0.113.7", PASSWORD, "Амстердам", "🇳🇱",
                                  connect=lambda *a: FakeConn(*a, **conn_kw), **kw)

    def test_add_flow(self):
        servers.init_servers()
        res = self.add()
        t = res["tunnel"]
        self.assertEqual(t.key, "s203_0_113_7")
        self.assertEqual((t.host, t.ssh, t.port), ("203.0.113.7", "root@203.0.113.7", 49778))
        self.assertIn(t.key, awgctl.TUNNELS)
        self.assertTrue(res["key_added"])
        self.assertTrue(res["fingerprint"].startswith("SHA256:"))
        conn = FakeConn.instances[0]
        self.assertTrue(conn.closed)
        cmds = "\n".join(c for c, _ in conn.cmds)
        self.assertIn('restrict,from="203.0.113.10",command="/usr/local/bin/awgbot-remote" ' + PUB, cmds)
        self.assertIn("authorized_keys.bak-awgbot-", cmds)
        wrapper = [stdin for c, stdin in conn.cmds if stdin]
        self.assertEqual(wrapper, [open(REPO_WRAPPER).read()])
        self.assertEqual(open(os.path.join(awgctl.SSH_DIR, "known_hosts.s203_0_113_7")).read(),
                         "203.0.113.7 ssh-ed25519 %s\n" % HOSTKEY)
        # дальше — только по ключу, через обёртку
        self.assertEqual([op for _, op in self.rexec_calls], ["exec cat /opt/amnezia/awg/awg0.conf", "inspect"])
        saved = json.load(open(servers.servers_path()))
        self.assertIn("s203_0_113_7", [s["key"] for s in saved["servers"]])

    def test_password_never_persisted(self):
        servers.init_servers()
        self.add()
        self.assertNotIn(PASSWORD, self.all_files_text())
        self.assertNotIn(PASSWORD, json.dumps([servers.tunnel_to_dict(t) for t in awgctl.TUNNELS.values()],
                                              ensure_ascii=False))

    def test_idempotent_when_key_present(self):
        servers.init_servers()
        res = servers.add_server("198.51.100.20", PASSWORD, "Рига", "🇱🇻", update=True,
                                 connect=lambda *a: FakeConn(*a, present=True))
        self.assertFalse(res["key_added"])
        self.assertEqual(res["tunnel"].key, "riga")       # ключ туннеля прежний
        self.assertEqual(list(awgctl.TUNNELS), ["awg2", "riga"])
        cmds = "\n".join(c for c, _ in FakeConn.instances[0].cmds)
        self.assertNotIn(">> ~/.ssh/authorized_keys", cmds.split("else")[0])

    def test_duplicate_rejected(self):
        servers.init_servers()
        with self.assertRaises(AwgError):
            servers.add_server("198.51.100.20", PASSWORD, "Рига", connect=lambda *a: FakeConn(*a))
        with self.assertRaises(AwgError):
            servers.add_server("203.0.113.10", PASSWORD, "x", connect=lambda *a: FakeConn(*a))

    def test_failure_rolls_back(self):
        servers.init_servers()
        def bad_rexec(t, op, stdin=None, check=True):
            raise AwgError("Сервер недоступен: Permission denied (publickey)")
        awgctl.rexec = bad_rexec
        with self.assertRaises(AwgError):
            self.add()
        conn = FakeConn.instances[0]
        undo = [c for c, _ in conn.cmds][-2:]
        self.assertEqual(undo[0].split(" ")[0:2], ["cp", "-a"])        # authorized_keys из бэкапа
        self.assertIn("authorized_keys.bak-awgbot-", undo[0])
        self.assertEqual(undo[1], "rm -f /usr/local/bin/awgbot-remote")  # обёртки до нас не было
        self.assertNotIn("s203_0_113_7", awgctl.TUNNELS)
        self.assertFalse(os.path.exists(os.path.join(awgctl.SSH_DIR, "known_hosts.s203_0_113_7")))
        self.assertTrue(conn.closed)

    def test_missing_container_stops_before_install(self):
        servers.init_servers()
        with self.assertRaises(AwgError):
            self.add(conn_kw={"fail_on": "State.Running"})
        cmds = "\n".join(c for c, _ in FakeConn.instances[0].cmds)
        self.assertNotIn("authorized_keys", cmds)

    def test_parse_target(self):
        self.assertEqual(servers.parse_target("1.2.3.4"), ("root", "1.2.3.4", 22))
        self.assertEqual(servers.parse_target("admin@1.2.3.4:2222"), ("admin", "1.2.3.4", 2222))
        for bad in ("", "1.2.3", "1.2.3.400", "a;b@1.2.3.4", "1.2.3.4; id"):
            with self.assertRaises(AwgError):
                servers.parse_target(bad)


class TestRemove(Base):
    def test_remove_archives_and_readd_restores(self):
        servers.init_servers()
        servers.add_server("203.0.113.7", PASSWORD, "Амстердам", "🇳🇱", connect=lambda *a: FakeConn(*a))
        k = "s203_0_113_7"
        state = {"clients": {"PUBX": {"tunnel": k, "name": "Ната"}, "PUBF": {"tunnel": "awg2", "name": "Ф"}}}
        awgctl._save_disabled({k: {"PUBD": {"ip": "10.8.1.9"}}})
        open(os.path.join(self.d, "monitor_state.%s.json" % k), "w").write("{}")
        res = servers.remove_server(state, k)
        self.assertTrue(res["revoked"])
        self.assertEqual(self.rexec_calls[-1][1], "revoke " + PUB.split()[1])
        self.assertNotIn(k, awgctl.TUNNELS)
        self.assertNotIn(k, [s["key"] for s in json.load(open(servers.servers_path()))["servers"]])
        self.assertEqual(list(state["clients"]), ["PUBF"])
        self.assertNotIn(k, awgctl.load_disabled())
        self.assertFalse(os.path.exists(os.path.join(self.d, "monitor_state.%s.json" % k)))
        arch = servers.find_archive("203.0.113.7")
        self.assertIn("PUBX", arch[1]["clients"])
        # тот же сервер снова — тот же ключ туннеля и записи возвращаются
        servers.add_server("203.0.113.7", PASSWORD, "Амстердам", "🇳🇱", key=arch[1]["key"],
                           connect=lambda *a: FakeConn(*a, present=True))
        self.assertEqual(servers.restore_state(state, *arch), 1)
        self.assertIn("PUBX", state["clients"])
        self.assertIn("PUBD", awgctl.load_disabled()[k])

    def test_revoke_failure_is_best_effort(self):
        servers.init_servers()
        def down(t, op, stdin=None, check=True):
            raise AwgError("Сервер Рига недоступен")
        awgctl.rexec = down
        res = servers.remove_server({"clients": {}}, "riga")
        self.assertFalse(res["revoked"])
        self.assertIn("недоступен", res["revoke_error"])
        self.assertNotIn("riga", awgctl.TUNNELS)


@unittest.skipUnless(os.path.exists(REPO_WRAPPER), "обёртка только в репозитории")
class TestWrapperRevoke(unittest.TestCase):
    def test_revoke_only_bot_lines(self):
        import importlib.machinery, importlib.util
        loader = importlib.machinery.SourceFileLoader("awr", REPO_WRAPPER)
        spec = importlib.util.spec_from_loader("awr", loader)
        w = importlib.util.module_from_spec(spec)
        loader.exec_module(w)
        b64 = PUB.split()[1]
        self.assertEqual(w.classify("revoke " + b64)[0], "revoke")
        for bad in ("revoke x", "revoke " + b64 + " ; id", "revoke AAAAB3NzaC1yc2E" + "A" * 50):
            with self.assertRaises(w.Denied):
                w.classify(bad)
        d = tempfile.mkdtemp()
        path = os.path.join(d, "authorized_keys")
        with open(path, "w") as f:
            f.write("ssh-ed25519 AAAAother admin\n"
                    "ssh-ed25519 %s unrestricted-same-key\n" % b64 +
                    'restrict,from="203.0.113.10",command="/usr/local/bin/awgbot-remote" %s\n' % PUB)
        os.chmod(path, 0o600)
        self.assertEqual(w.revoke(b64, path), 1)
        left = open(path).read()
        self.assertIn("AAAAother", left)
        self.assertIn("unrestricted-same-key", left)
        self.assertNotIn("awgbot-remote", left)
        self.assertEqual(oct(os.stat(path).st_mode & 0o777), "0o600")
        self.assertEqual(w.revoke(b64, path), 0)
        shutil.rmtree(d)


class TestBotDialog(Base):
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
        self.edits, self.deleted, self.replies = [], [], []
        self.orig = (b.safe_edit, b.bot.delete_message, b.bot.reply_to, b.is_admin, b.is_owner,
                     servers.add_server, b.save_state, b.notify_admins, b.bot.answer_callback_query)
        b.safe_edit = lambda chat, mid, text, kb: self.edits.append(text)
        b.bot.delete_message = lambda chat, mid: self.deleted.append(mid)
        b.bot.reply_to = lambda m, text, **k: self.replies.append(text)
        b.is_admin = b.is_owner = lambda uid: True
        b.save_state = lambda: None
        b.notify_admins = lambda *a, **k: None
        b.bot.answer_callback_query = lambda *a, **k: None
        self.add_calls = []
        def fake_add(target, password, name, flag="", progress=None, **kw):
            self.add_calls.append((target, password, name, flag))
            progress("Подключаюсь…")
            t = awgctl.Tunnel(key="s203_0_113_7", container="amnezia-awg2", iface="awg0",
                              conf="/opt/amnezia/awg/awg0.conf", tool="awg", port=40000,
                              obfuscated=True, vpn_container="amnezia-awg2", vpn_proto="awg",
                              title="AmneziaWG 3.1 · порт 40000", server=name, flag=flag,
                              host="203.0.113.7", ssh="root@203.0.113.7")
            awgctl.TUNNELS[t.key] = t
            return {"tunnel": t, "fingerprint": "SHA256:xyz", "key_type": "ssh-ed25519",
                    "port": 40000, "peers": 2, "key_added": True}
        servers.add_server = fake_add

    def tearDown(self):
        b = self.b
        (b.safe_edit, b.bot.delete_message, b.bot.reply_to, b.is_admin, b.is_owner,
         servers.add_server, b.save_state, b.notify_admins, b.bot.answer_callback_query) = self.orig
        b.PENDING.clear()
        super().tearDown()

    def msg(self, text, mid):
        return types.SimpleNamespace(text=text, message_id=mid, from_user=types.SimpleNamespace(id=7),
                                     chat=types.SimpleNamespace(id=7))

    def test_full_dialog(self):
        b = self.b
        cb = types.SimpleNamespace(id="1", from_user=types.SimpleNamespace(id=7))
        b.route(cb, 7, 100, "srv_add")
        b.on_text(self.msg("203.0.113.7", 1))
        b.on_text(self.msg("Амстердам", 2))
        b.on_text(self.msg("🇳🇱", 3))
        self.assertIn("пароль", self.edits[-1])
        pm = self.msg(PASSWORD, 4)
        b.on_text(pm)
        self.assertEqual(self.deleted, [4])               # сообщение с паролем удалено
        self.assertIsNone(pm.text)
        self.assertEqual(self.add_calls, [("203.0.113.7", PASSWORD, "Амстердам", "🇳🇱")])
        self.assertNotIn(7, b.PENDING)
        self.assertNotIn(PASSWORD, json.dumps(b.STATE, ensure_ascii=False))
        self.assertIn("добавлен", self.edits[-1])
        self.assertNotIn(PASSWORD, "\n".join(self.edits + self.replies))

    def test_bad_ip_repeats_step_and_cancel(self):
        b = self.b
        cb = types.SimpleNamespace(id="1", from_user=types.SimpleNamespace(id=7))
        b.route(cb, 7, 100, "srv_add")
        b.on_text(self.msg("не ip", 1))
        self.assertEqual(b.PENDING[7]["what"], "srv_host")
        self.assertTrue(self.replies)
        b.route(cb, 7, 100, "srv_cancel")
        self.assertNotIn(7, b.PENDING)

    def test_expired_dialog(self):
        b = self.b
        b.PENDING[7] = {"what": "srv_pass", "mid": 100, "at": 0, "target": "203.0.113.7",
                        "name": "x", "flag": ""}
        b.on_text(self.msg(PASSWORD, 9))
        self.assertEqual(self.deleted, [9])
        self.assertEqual(self.add_calls, [])
        self.assertIn("устарел", self.edits[-1])

    def test_remove_confirm_and_finland_note(self):
        b = self.b
        servers.init_servers()
        cb = types.SimpleNamespace(id="1", from_user=types.SimpleNamespace(id=7))
        b.route(cb, 7, 100, "srv_rm1:awg2")
        self.assertIn("продолжит работать на этом сервере", self.edits[-1])
        b.route(cb, 7, 100, "srv_rm1:riga")
        self.assertIn("НЕ удаляются", self.edits[-1])
        self.assertIn("riga", awgctl.TUNNELS)              # подтверждение ещё не нажато
        b.route(cb, 7, 100, "srv_rm2:riga")
        self.assertNotIn("riga", awgctl.TUNNELS)
        self.assertIn("убран", self.edits[-1])


if __name__ == "__main__":
    unittest.main(verbosity=2)
