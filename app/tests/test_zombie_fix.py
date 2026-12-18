# -*- coding: utf-8 -*-
"""Ложные тревоги, когда у самого бота кончились процессы (инцидент 09.12.2026):
docker inspect падал с дампом регистров Go, а бот писал «контейнер не найден … gs 0x0»;
ssh не поднимал ControlMaster, а бот писал «Рига не отвечает по SSH».
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("AWGBOT_TOKEN", "0:фальшивый-токен-для-тестов")

import awgctl
import fixtures
import monitor

GO_CRASH = """runtime/cgo: pthread_create failed: Resource temporarily unavailable
SIGABRT: abort
PC=0x19d63a3 m=0 sigcode=18446744073709551610

goroutine 0 gp=0x1dca940 m=0 mp=0x1dcc040 [idle]:
runtime: g 0 gp=0x1dca940: unknown pc 0x19d63a3
00007ffeaa563b20:                    00000000 00000000          ........
rax    0x0
r8     0xa
rflags 0x246
fs     0x0
gs     0x0"""


def cfg(**kw):
    c = monitor.default_config()
    c.update(kw)
    return c


class TestFirstErrorLine(unittest.TestCase):

    def test_skips_blank_and_dump(self):
        self.assertEqual(monitor.first_error_line("\n\n  \nError: No such object: x\n"),
                         "Error: No such object: x")
        self.assertEqual(monitor.first_error_line(GO_CRASH),
                         "runtime/cgo: pthread_create failed: Resource temporarily unavailable")

    def test_register_tail_is_never_the_answer(self):
        self.assertNotIn("gs 0x0", monitor.first_error_line(GO_CRASH))
        self.assertEqual(monitor.first_error_line("goroutine 0 [idle]:\ngs     0x0"), "")

    def test_truncates(self):
        self.assertEqual(len(monitor.first_error_line("x" * 500, 160)), 160)


class TestProbeLocalCheckFailed(unittest.TestCase):

    def test_crashed_docker_is_check_failed_not_missing(self):
        s = monitor.probe_local(lambda argv: ("", GO_CRASH, 2), cfg())
        self.assertEqual(s.health, "check_failed")
        self.assertIn("pthread_create", s.error)
        self.assertNotIn("0x0", s.error)

    def test_spawn_error_is_check_failed(self):
        s = monitor.probe_local(lambda argv: ("", "[Errno 11] Resource temporarily unavailable", 1), cfg())
        self.assertEqual(s.health, "check_failed")

    def test_no_such_object_still_missing(self):
        for msg in ("Error: No such object: amnezia-awg2", "Error: No such container: amnezia-awg2"):
            s = monitor.probe_local(lambda argv, m=msg: ("", m, 1), cfg())
            self.assertEqual(s.health, "missing", msg)

    def test_unreachable_marker_still_unreachable(self):
        s = monitor.probe_local(lambda argv: ("", "SERVER_UNREACHABLE Сервер Рига недоступен: x", 255), cfg())
        self.assertEqual(s.health, "unreachable")

    def test_check_failed_marker_from_remote(self):
        s = monitor.probe_local(lambda argv: ("", "CHECK_FAILED ssh не запускается: [Errno 11]", 255), cfg())
        self.assertEqual(s.health, "check_failed")
        self.assertNotIn("CHECK_FAILED", s.error)

    def test_awg_show_crash_is_check_failed_but_missing_iface_is_iface_down(self):
        import json
        insp = json.dumps([{"State": {"Running": True, "Status": "running", "RestartCount": 0}}])

        def crash(argv):
            return (insp, "", 0) if argv[1] == "inspect" else ("", GO_CRASH, 2)

        def nodev(argv):
            return (insp, "", 0) if argv[1] == "inspect" else ("", "Unable to access interface: No such device", 1)

        self.assertEqual(monitor.probe_local(crash, cfg()).health, "check_failed")
        self.assertEqual(monitor.probe_local(nodev, cfg()).health, "iface_down")


class TestTickCheckFailed(unittest.TestCase):

    def _snap(self):
        return monitor.LocalSnapshot(check_failed=True, error="pthread_create failed")

    def test_needs_three_in_a_row_and_text_is_honest(self):
        rt, c = monitor.Runtime(), cfg()
        self.assertEqual(monitor.tick_local(1000, c, rt, self._snap()), [])
        self.assertEqual(monitor.tick_local(1060, c, rt, self._snap()), [])
        al = monitor.tick_local(1120, c, rt, self._snap())
        self.assertEqual(len(al), 1)
        self.assertNotIn("не найден", al[0].text)
        self.assertIn("не удалось проверить", al[0].text)
        self.assertIn("pthread_create", al[0].text)

    def test_one_failed_check_between_good_ones_is_silent(self):
        rt, c = monitor.Runtime(), cfg()
        ok = monitor.LocalSnapshot(container_exists=True, running=True, status="running",
                                   iface_up=True, listen_port=46102)
        monitor.tick_local(1000, c, rt, self._snap())
        monitor.tick_local(1060, c, rt, ok)
        self.assertEqual(rt.local_unreach_streak, 0)
        monitor.tick_local(1120, c, rt, self._snap())
        self.assertEqual(monitor.tick_local(1180, c, rt, self._snap()), [])

    def test_recovers_after_check_failed_alarm(self):
        rt, c = monitor.Runtime(), cfg()
        for t in (1000, 1060, 1120):
            monitor.tick_local(t, c, rt, self._snap())
        ok = monitor.LocalSnapshot(container_exists=True, running=True, status="running",
                                   iface_up=True, listen_port=46102)
        rec = monitor.tick_local(1180, c, rt, ok)
        self.assertEqual([a.kind for a in rec], ["recover"])

    def test_real_missing_still_alerts_immediately(self):
        rt = monitor.Runtime()
        al = monitor.tick_local(1000, cfg(), rt, monitor.LocalSnapshot(error="No such object"))
        self.assertEqual(len(al), 1)
        self.assertIn("не найден", al[0].text)


class _Run:
    def __init__(self, rc, out=b"", err=b""):
        self.returncode, self.stdout, self.stderr = rc, out, err




class TestRexecLocalFailures(unittest.TestCase):

    def setUp(self):
        awgctl._HOST_DOWN.clear()
        self.t = fixtures.PROD_TUNNELS["riga"]
        self.assertTrue(awgctl.is_remote(self.t))

    def test_oserror_is_local_and_does_not_mark_host_down(self):
        with mock.patch.object(subprocess, "run", side_effect=BlockingIOError(11, "Resource temporarily unavailable")):
            out, err, rc = awgctl.remote_run(self.t, ["docker", "inspect", "x"])
        self.assertTrue(err.startswith("CHECK_FAILED"))
        self.assertEqual(awgctl.server_unavailable(self.t), "")

    def test_control_master_failure_retries_without_mux(self):
        calls = []

        def fake(argv, **kw):
            calls.append(argv)
            if len(calls) == 1:
                return _Run(255, err=b"Failed to connect to new control master\n")
            return _Run(0, out=b"[]")

        with mock.patch.object(subprocess, "run", side_effect=fake):
            out, err, rc = awgctl.remote_run(self.t, ["docker", "inspect", "x"])
        self.assertEqual((out, rc), ("[]", 0))
        self.assertIn("ControlMaster=auto", calls[0])
        self.assertIn("ControlPath=none", calls[1])
        self.assertEqual(awgctl.server_unavailable(self.t), "")

    def test_real_network_failure_is_still_unreachable(self):
        err = b"ssh: connect to host 192.0.2.9 port 22: Connection timed out\n"
        with mock.patch.object(subprocess, "run", return_value=_Run(255, err=err)):
            out, e, rc = awgctl.remote_run(self.t, ["docker", "inspect", "x"])
        self.assertTrue(e.startswith("SERVER_UNREACHABLE"))
        self.assertIn("Connection timed out", e)
        self.assertNotEqual(awgctl.server_unavailable(self.t), "")

    def test_fork_failure_in_ssh_stderr_is_local(self):
        with mock.patch.object(subprocess, "run", return_value=_Run(255, err=b"fork failed: Resource temporarily unavailable\n")):
            out, e, rc = awgctl.remote_run(self.t, ["docker", "inspect", "x"])
        self.assertTrue(e.startswith("CHECK_FAILED"))


class TestShortErr(unittest.TestCase):

    def test_short_kept_long_trimmed(self):
        self.assertEqual(awgctl.short_err("boom"), "boom")
        self.assertEqual(awgctl.short_err(GO_CRASH),
                         "runtime/cgo: pthread_create failed: Resource temporarily unavailable")
        self.assertLessEqual(len(awgctl.short_err("y" * 5000)), 300)


class TestPidsWarning(unittest.TestCase):

    def setUp(self):
        import bot
        self.bot = bot
        self.d = tempfile.mkdtemp()
        self.sent = []
        self.orig = (bot.bot.send_message, dict(bot.STATE))
        bot.bot.send_message = lambda uid, text, **kw: self.sent.append((uid, text))
        bot.STATE["owner"] = 42
        bot._PIDS.update(last=0.0, warned=False)

    def tearDown(self):
        self.bot.bot.send_message = self.orig[0]
        self.bot.STATE.clear()
        self.bot.STATE.update(self.orig[1])

    def _set(self, cur, mx):
        for name, val in (("pids.current", cur), ("pids.max", mx)):
            with open(os.path.join(self.d, name), "w") as f:
                f.write(str(val))

    def test_usage_reads_cgroup_and_ignores_max(self):
        self._set(10, 100)
        self.assertEqual(self.bot.pids_usage(self.d), (10, 100))
        self._set(10, "max")
        self.assertIsNone(self.bot.pids_usage(self.d))
        self.assertIsNone(self.bot.pids_usage(os.path.join(self.d, "nope")))

    def test_warns_once_over_80_percent_and_rearms_below_60(self):
        self._set(50, 100)
        self.bot.check_pids_once(1000, self.d)
        self.assertEqual(self.sent, [])
        self._set(85, 100)
        self.bot.check_pids_once(1100, self.d)
        self.bot.check_pids_once(1200, self.d)
        self.assertEqual(len(self.sent), 1)
        self.assertIn("85 из 100", self.sent[0][1])
        self._set(30, 100)
        self.bot.check_pids_once(1300, self.d)
        self._set(90, 100)
        self.bot.check_pids_once(1400, self.d)
        self.assertEqual(len(self.sent), 2)

    def test_throttled_to_once_a_minute(self):
        self._set(95, 100)
        self.bot.check_pids_once(1000, self.d)
        self.bot._PIDS["warned"] = False
        self.bot.check_pids_once(1010, self.d)
        self.assertEqual(len(self.sent), 1)


class TestComposeHasInit(unittest.TestCase):

    def test_init_true(self):
        p = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                         "docker-compose.yml")
        with open(p, encoding="utf-8") as f:
            txt = f.read()
        self.assertRegex(txt, r"(?m)^\s+init:\s*true\s*$")


if __name__ == "__main__":
    unittest.main()
