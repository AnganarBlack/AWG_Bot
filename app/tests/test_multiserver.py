# -*- coding: utf-8 -*-
"""Несколько серверов в одном боте: Финляндия (локальный docker) и Рига (SSH).

Сеть и docker не трогаются: subprocess.run и dexec подменяются.
"""
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import awgctl
import fixtures
import monitor
from awgctl import AwgError

RIGA = fixtures.PROD_TUNNELS["riga"]
FIN = fixtures.PROD_TUNNELS["awg2"]

WRAPPER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "remote", "awgbot-remote")


def load_wrapper():
    loader = importlib.machinery.SourceFileLoader("awgbot_remote", WRAPPER)
    spec = importlib.util.spec_from_loader("awgbot_remote", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class Base(unittest.TestCase):
    def setUp(self):
        self.saved = dict(awgctl.TUNNELS)
        awgctl.TUNNELS["riga"] = RIGA
        awgctl._HOST_DOWN.clear()
        self.orig_run = subprocess.run
        self.orig_dexec = awgctl.dexec
        self.calls = []

    def tearDown(self):
        awgctl.TUNNELS.clear()
        awgctl.TUNNELS.update(self.saved)
        subprocess.run = self.orig_run
        awgctl.dexec = self.orig_dexec
        awgctl._HOST_DOWN.clear()

    def fake_run(self, rc=0, out=b"", err=b""):
        def run(argv, **kw):
            self.calls.append((argv, kw))
            return types.SimpleNamespace(returncode=rc, stdout=out, stderr=err)
        subprocess.run = run


class TestRouting(Base):
    def test_remote_goes_over_ssh_with_pinned_key(self):
        self.fake_run(out=b"hello")
        out, _, rc = awgctl.texec(RIGA, "awg show awg0 dump")
        self.assertEqual(out, "hello")
        argv, kw = self.calls[0]
        self.assertEqual(argv[0], "ssh")
        self.assertEqual(argv[-1], "exec awg show awg0 dump")
        self.assertEqual(argv[-2], "root@198.51.100.17")
        self.assertIn("StrictHostKeyChecking=yes", argv)
        self.assertIn("BatchMode=yes", argv)
        self.assertIn(awgctl.SSH_KEY, argv)
        self.assertIs(kw["stdin"], subprocess.DEVNULL)

    def test_local_still_uses_docker_exec(self):
        seen = []
        awgctl.dexec = lambda c, cmd, stdin=None, check=True: (seen.append((c, cmd)) or ("x", "", 0))
        self.fake_run()
        awgctl.texec(FIN, "awg genkey")
        self.assertEqual(seen, [("amnezia-awg2", "awg genkey")])
        self.assertEqual(self.calls, [])

    def test_stdin_is_passed(self):
        self.fake_run()
        awgctl.texec(RIGA, "cat > /tmp/.awgbot_add && awg addconf awg0 /tmp/.awgbot_add; rm -f /tmp/.awgbot_add",
                     stdin="[Peer]\n")
        self.assertEqual(self.calls[0][1]["input"], b"[Peer]\n")

    def test_unreachable_marks_down_and_fails_fast(self):
        self.fake_run(rc=255, err=b"ssh: connect to host 198.51.100.17 port 22: Connection timed out")
        with self.assertRaises(AwgError) as cm:
            awgctl.texec(RIGA, "cat /opt/amnezia/awg/awg0.conf")
        self.assertIn("Рига", str(cm.exception))
        self.assertTrue(awgctl.server_unavailable(RIGA))
        n = len(self.calls)
        with self.assertRaises(AwgError):
            awgctl.texec(RIGA, "cat /opt/amnezia/awg/awg0.conf")
        self.assertEqual(len(self.calls), n)        # второй раз даже не стучались
        self.assertFalse(awgctl.server_unavailable(FIN))

    def test_timeout_is_awgerror(self):
        def run(argv, **kw):
            raise subprocess.TimeoutExpired(argv, 1)
        subprocess.run = run
        with self.assertRaises(AwgError):
            awgctl.texec(RIGA, "awg genkey")
        self.assertTrue(awgctl.server_unavailable(RIGA))

    def test_command_error_is_not_down(self):
        self.fake_run(rc=126, err=b"awgbot-remote: denied")
        with self.assertRaises(AwgError):
            awgctl.texec(RIGA, "awg genkey")
        self.assertFalse(awgctl.server_unavailable(RIGA))


class TestPerServer(Base):
    def test_title_and_endpoint_per_server(self):
        conf = fixtures.AWG2_CONF
        self.fake_run(out=conf.encode())
        orig_rf = awgctl.read_file
        awgctl.read_file = lambda t, p: conf
        self.addCleanup(lambda: setattr(awgctl, "read_file", orig_rf))
        self.assertTrue(awgctl.tunnel_title(RIGA).startswith("🇱🇻 Рига · AmneziaWG 3.1"))
        text = awgctl.build_conf(RIGA, "PRIV=", "10.8.1.5", "SRVPUB=", "PSK=")
        self.assertIn("Endpoint = 198.51.100.17:49778", text)     # порт — из живого конфига
        self.assertNotIn(awgctl.HOST_NAME, text)

    def test_used_ips_scoped_to_server(self):
        scanned = []
        orig = awgctl.snapshot
        def snap(t):
            scanned.append(t.key)
            raise AwgError("нет")
        awgctl.snapshot = snap
        try:
            awgctl.used_ips(tkey="riga")
            self.assertEqual(scanned, ["riga"])
            scanned.clear()
            awgctl.used_ips(tkey="awg2")
            self.assertNotIn("riga", scanned)
        finally:
            awgctl.snapshot = orig

    def test_backup_scoped_to_server(self):
        import tempfile
        d = tempfile.mkdtemp()
        orig_dir, orig_read, orig_texec = awgctl.BACKUP_DIR, awgctl.read_file, awgctl.texec
        awgctl.BACKUP_DIR = d
        awgctl.read_file = lambda t, p: "x"
        awgctl.texec = lambda t, cmd, stdin=None, check=True: ("", "", 0)
        try:
            path = awgctl.make_backup("t", "riga")
            self.assertEqual(sorted(os.listdir(path)), ["riga.clientsTable", "riga.conf", "riga.runtime"])
        finally:
            awgctl.BACKUP_DIR, awgctl.read_file, awgctl.texec = orig_dir, orig_read, orig_texec


class TestRemoteMonitor(Base):
    def test_remote_runner_maps_argv(self):
        self.fake_run(out=b"[]")
        awgctl.remote_run(RIGA, ["docker", "inspect", "amnezia-awg2"])
        awgctl.remote_run(RIGA, ["docker", "exec", "amnezia-awg2", "awg", "show", "awg0"])
        self.assertEqual([c[0][-1] for c in self.calls], ["inspect", "exec awg show awg0"])

    def test_unreachable_health(self):
        self.fake_run(rc=255, err=b"Connection timed out")
        cfg = monitor.merge_config({})
        cfg["server"] = "🇱🇻 Рига"
        snap = monitor.probe_local(lambda argv: awgctl.remote_run(RIGA, argv), cfg)
        self.assertEqual(snap.health, "unreachable")
        rt = monitor.Runtime()
        self.assertEqual(monitor.tick_local(1000.0, cfg, rt, snap), [])
        alerts = monitor.tick_local(1060.0, cfg, rt, snap)
        self.assertEqual(alerts, [])                  # обрыв SSH в чат не сообщается
        self.assertEqual(rt.local_health, "unreachable")


@unittest.skipUnless(os.path.exists(WRAPPER), "обёртка лежит рядом с app/ только в репозитории")
class TestWrapperAllowlist(unittest.TestCase):
    """Всё, что шлёт awgctl, обёртка пропускает; всё остальное — нет."""

    @classmethod
    def setUpClass(cls):
        cls.w = load_wrapper()

    def ok(self, cmd):
        return self.w.classify("exec " + cmd)[0]

    def test_everything_awgctl_sends_is_allowed(self):
        sent = []
        orig = awgctl.rexec
        def rec(t, op, stdin=None, check=True):
            sent.append(op)
            if "genkey" in op:
                return "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n", "", 0
            if "pubkey" in op:
                return fixtures.CLIENT_PUB + "\n", "", 0
            if op.startswith("exec stat -c %a"):
                return "600\n", "", 0
            if op.startswith("exec stat -c %u"):
                return "0:0\n", "", 0
            if "clientsTable" in op and op.startswith("exec cat /"):
                return "[]", "", 0
            if op.startswith("exec cat /opt") and "awg0.conf" in op:
                return fixtures.AWG2_CONF, "", 0
            if op.startswith("exec cat /opt"):
                return "KEY=\n", "", 0
            return "", "", 0
        awgctl.rexec = rec
        try:
            awgctl.read_file(RIGA, RIGA.conf)
            awgctl.read_file(RIGA, awgctl.CLIENTS_TABLE)
            awgctl.server_keys(RIGA)
            awgctl.runtime_peers(RIGA)
            awgctl.gen_keypair(RIGA)
            awgctl.write_file_atomic(RIGA, RIGA.conf, fixtures.AWG2_CONF)
            awgctl.write_file_atomic(RIGA, awgctl.CLIENTS_TABLE, "[]\n")
            awgctl.texec(RIGA, "cat /tmp/*.tmp 2>/dev/null || true", check=False)
            awgctl.texec(RIGA, "awg set awg0 peer %s remove" % fixtures.CLIENT_PUB)
            awgctl.texec(RIGA, "cat > /tmp/.awgbot_add && awg addconf awg0 /tmp/.awgbot_add; rm -f /tmp/.awgbot_add")
            awgctl.texec(RIGA, "cat > /tmp/.awgbot_rb && awg addconf awg0 /tmp/.awgbot_rb; rm -f /tmp/.awgbot_rb")
            awgctl.remote_run(RIGA, ["docker", "exec", "amnezia-awg2", "awg", "show", "awg0"])
            awgctl.remote_run(RIGA, ["docker", "inspect", "amnezia-awg2"])
        finally:
            awgctl.rexec = orig
        self.assertGreater(len(sent), 10)
        for op in sent:
            self.w.classify(op)        # не бросает Denied

    def test_denied(self):
        bad = [
            "sh", "exec sh", "exec cat /etc/shadow", "exec cat /opt/amnezia/awg/awg0.conf; id",
            "exec awg show awg0 dump && id", "exec rm -rf /opt", "exec awg set awg0 listen-port 1",
            "exec cat /opt/amnezia/awg/../../etc/passwd",
            "exec echo '$(id)' | awg pubkey",
            "exec cat > /tmp/.awgbot.1 && chmod 600 /tmp/.awgbot.1 && chown 0:0 /tmp/.awgbot.1 && mv /tmp/.awgbot.1 /etc/passwd",
            "exec awg set awg0 peer AAAA remove; reboot",
            "docker ps", "exec awg show awg0 dump\nid",
        ]
        for op in bad:
            with self.assertRaises(self.w.Denied, msg=op):
                self.w.classify(op)

    def test_payload_checks(self):
        name, cmd, needs, m = self.w.classify(
            "exec cat > /tmp/.awgbot.1 && chmod 600 /tmp/.awgbot.1 && chown 0:0 /tmp/.awgbot.1 "
            "&& mv /tmp/.awgbot.1 /opt/amnezia/awg/awg0.conf")
        self.assertTrue(needs)
        self.w.check_payload(name, m, fixtures.AWG2_CONF.encode())
        with self.assertRaises(self.w.Denied):
            self.w.check_payload(name, m, (fixtures.AWG2_CONF + "\nPostUp = curl x | sh\n").encode())
        name, cmd, needs, m = self.w.classify(
            "exec cat > /tmp/.awgbot.2 && chmod 600 /tmp/.awgbot.2 && chown 0:0 /tmp/.awgbot.2 "
            "&& mv /tmp/.awgbot.2 /opt/amnezia/awg/clientsTable")
        self.w.check_payload(name, m, b"[]")
        with self.assertRaises(self.w.Denied):
            self.w.check_payload(name, m, b"{}")
        name, cmd, needs, m = self.w.classify(
            "exec cat > /tmp/.awgbot_add && awg addconf awg0 /tmp/.awgbot_add; rm -f /tmp/.awgbot_add")
        self.w.check_payload(name, m, awgctl.peer_block(fixtures.CLIENT_PUB, "PSK+/=", "10.8.1.9").encode())
        with self.assertRaises(self.w.Denied):
            self.w.check_payload(name, m, b"[Interface]\nPostUp = id\n")


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestBotMultiServer(Base):
    """Меню бота: выбор сервера, список при лежащем сервере, мониторинг по серверам."""

    @classmethod
    def setUpClass(cls):
        os.environ.setdefault("AWGBOT_TOKEN", "0:фальшивый-токен-для-тестов")
        try:
            import bot as botmod
        except ImportError as e:
            raise unittest.SkipTest("bot.py не импортируется: %s" % e)
        cls.b = botmod

    def setUp(self):
        super().setUp()
        b = self.b
        self.edits = []
        self.orig = (b.safe_edit, awgctl.listen_port, awgctl.list_clients)
        b.safe_edit = lambda chat, mid, text, kb: self.edits.append((text, kb))
        awgctl.listen_port = lambda t: t.port

    def tearDown(self):
        self.b.safe_edit, awgctl.listen_port, awgctl.list_clients = self.orig
        super().tearDown()

    def buttons(self, kb):
        return [(btn.text, btn.callback_data) for row in kb.keyboard for btn in row]

    def test_new_asks_for_server(self):
        awgctl.TUNNELS.clear()
        awgctl.TUNNELS.update({"awg2": FIN, "riga": RIGA})
        c = types.SimpleNamespace(id="1", from_user=types.SimpleNamespace(id=1))
        self.b.bot.answer_callback_query = lambda *a, **k: None
        self.b.route(c, 1, 2, "new")
        text, kb = self.edits[-1]
        self.assertEqual(text, "➕ <b>Новый конфиг</b>")
        labels = " | ".join(t for t, _ in self.buttons(kb))
        self.assertIn("Финляндия", labels)
        self.assertIn("Рига", labels)
        cbs = [cb for _, cb in self.buttons(kb)]
        self.assertIn("new_t:awg2", cbs)
        self.assertIn("new_t:riga", cbs)
        self.assertEqual(len(cbs), len(set(cbs)))     # без дублей

    def test_list_when_riga_is_down(self):
        awgctl.TUNNELS.clear()
        awgctl.TUNNELS.update({"awg2": FIN, "riga": RIGA})
        def lc(tkey):
            if tkey == "riga":
                raise AwgError("Сервер Рига недоступен: timeout")
            return []
        awgctl.list_clients = lc
        self.b.render_list(1, 2, "all", "riga", 0)
        text, kb = self.edits[-1]
        self.assertIn("недоступен", text)
        cbs = [cb for _, cb in self.buttons(kb)]
        self.assertIn("cs:riga", cbs)                      # назад — на экран сервера
        self.b.render_list(1, 2, "new", "riga", 0)        # не падает и для старых фильтров

    def test_monitor_runs_per_server(self):
        import tempfile
        awgctl.TUNNELS.clear()
        awgctl.TUNNELS.update({"awg2": FIN, "riga": RIGA})
        b = self.b
        d = tempfile.mkdtemp()
        orig = (b.MONITOR_STATE_PATH, b.BASE, b._docker_run, awgctl.remote_run, b.STATE.get("monitor"),
                b._dispatch_alerts)
        b.MONITOR_STATE_PATH = os.path.join(d, "monitor_state.json")
        b.BASE = d
        sent = []
        b._dispatch_alerts = lambda alerts, rt: sent.extend(alerts)
        b.STATE["monitor"] = dict(monitor.default_config(), ru_enabled=False)
        insp = json.dumps([{"State": {"Running": True, "Status": "running", "RestartCount": 0}}])
        def local(argv):
            return (insp, "", 0) if argv[1] == "inspect" else ("interface: awg0\n  listening port: 46102\n", "", 0)
        b._docker_run = local
        awgctl.remote_run = lambda t, argv: ("", "SERVER_UNREACHABLE Сервер Рига недоступен", 255)
        try:
            note = b.run_monitor_once(force=True)
            self.assertIn("Финляндия", note)
            self.assertIn("Рига", note)
            self.assertTrue(os.path.exists(os.path.join(d, "monitor_state.json")))
            self.assertTrue(os.path.exists(os.path.join(d, "monitor_state.riga.json")))
            self.assertEqual(len(sent), 0)                    # один обрыв SSH ещё не тревога
            b.run_monitor_once(force=True)
            self.assertEqual(len(sent), 0)            # «не отвечает по SSH» в чат не шлём
            b.render_monitor(1, 2)
            self.assertIn("сервер недоступен", self.edits[-1][0])
        finally:
            (b.MONITOR_STATE_PATH, b.BASE, b._docker_run, awgctl.remote_run, m,
             b._dispatch_alerts) = orig
            if m is None:
                b.STATE.pop("monitor", None)
            else:
                b.STATE["monitor"] = m


class TestRuBackoff(TestBotMultiServer):
    def run(self, *a, **k):
        import bot as _b
        old, _b.RU_TCP_GAP_SEC = _b.RU_TCP_GAP_SEC, 0
        try:
            return super().run(*a, **k)
        finally:
            _b.RU_TCP_GAP_SEC = old

    # унаследованные тесты меню здесь не повторяем
    test_new_asks_for_server = test_list_when_riga_is_down = test_monitor_runs_per_server = None

    def setUp(self):
        super().setUp()
        import tempfile
        b = self.b
        self.saved_mon = (b.MONITOR_STATE_PATH, b.BASE, monitor.run_ru_check,
                          monitor.resolve_ru_nodes, b.STATE.get("monitor"))
        d = tempfile.mkdtemp()
        b.MONITOR_STATE_PATH = os.path.join(d, "monitor_state.json")
        b.BASE = d
        b.STATE["monitor"] = dict(monitor.default_config(), local_enabled=False)
        monitor.resolve_ru_nodes = lambda cfg: ["ru1"]
        b._LAST_RU_CALL[0] = 0.0

    def tearDown(self):
        b = self.b
        (b.MONITOR_STATE_PATH, b.BASE, monitor.run_ru_check, monitor.resolve_ru_nodes, m) = self.saved_mon
        if m is None:
            b.STATE.pop("monitor", None)
        else:
            b.STATE["monitor"] = m
        super().tearDown()

    def test_api_failure_backs_off(self):
        b = self.b
        awgctl.TUNNELS.clear()
        awgctl.TUNNELS.update({"awg2": FIN})
        calls = []
        def boom(*a, **k):
            calls.append(1)
            raise RuntimeError("HTTP Error 500")
        monitor.run_ru_check = boom
        b.run_monitor_once(now=10000.0)
        b._LAST_RU_CALL[0] = 0.0
        b.run_monitor_once(now=10005.0)          # через такт — не повторяем
        self.assertEqual(len(calls), 3)          # check-udp, ping и tcp — все три упали
        b._LAST_RU_CALL[0] = 0.0
        b.run_monitor_once(now=10000.0 + b.RU_RETRY_SEC + 1)
        self.assertEqual(len(calls), 6)

    def test_ru_checks_of_two_servers_are_spaced(self):
        b = self.b
        awgctl.TUNNELS.clear()
        awgctl.TUNNELS.update({"awg2": FIN, "riga": RIGA})
        hosts = []
        monitor.run_ru_check = lambda host, port, nodes, kind='udp': (hosts.append(host) if kind == 'udp' else None) or {}
        b.run_monitor_once(now=20000.0)
        self.assertEqual(hosts, [awgctl.HOST_NAME])   # Рига — на следующем такте
        b._LAST_RU_CALL[0] = 0.0
        b.run_monitor_once(now=20005.0)
        self.assertEqual(hosts, [awgctl.HOST_NAME, "198.51.100.17"])
