# -*- coding: utf-8 -*-
"""Стейт-машина мониторинга: без спама, recovery с простоем, порог РФ."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import monitor


def cfg(**kw):
    c = monitor.default_config()
    c.update(kw)
    return c


def snap(**kw):
    s = monitor.LocalSnapshot(container_exists=True, running=True, status="running",
                              restart_count=0, iface_up=True, listen_port=46102)
    for k, v in kw.items():
        setattr(s, k, v)
    return s


class TestClassifyUdp(unittest.TestCase):

    def test_timeout_is_silent_not_hard_fail(self):
        # реальный ответ check-udp к молчащему сервису
        payload = [{"address": "198.51.100.235", "timeout": 1}]
        self.assertEqual(monitor.classify_udp_result(payload), "ok_or_silent")

    def test_connection_refused_is_hard_fail(self):
        payload = [{"address": "198.51.100.235", "error": "Connection refused"}]
        self.assertEqual(monitor.classify_udp_result(payload), "hard_fail")

    def test_none_is_unknown(self):
        self.assertEqual(monitor.classify_udp_result(None), "unknown")

    def test_most_threshold_needs_more_than_half(self):
        results = {
            "ru1": [{"timeout": 1}],
            "ru2": [{"error": "Connection refused"}],
            "ru3": [{"error": "Network is unreachable"}],
        }
        self.assertTrue(monitor.ru_hard_fail(results, "most"))
        self.assertFalse(monitor.ru_hard_fail(results, "all"))

    def test_all_silent_is_not_alarm(self):
        results = {n: [{"address": "x", "timeout": 1}] for n in ("ru1", "ru2", "ru3")}
        self.assertFalse(monitor.ru_hard_fail(results, "most"))
        self.assertFalse(monitor.ru_hard_fail(results, "all"))

    def test_unknown_nodes_do_not_inflate_denominator(self):
        results = {"ru1": [{"error": "Connection refused"}], "ru2": None, "ru3": None}
        self.assertTrue(monitor.ru_hard_fail(results, "all"))
        self.assertTrue(monitor.ru_hard_fail(results, "most"))


class TestParseLocal(unittest.TestCase):

    def test_awg_show_port(self):
        text = ("interface: awg0\n  public key: xxx\n  listening port: 46102\n"
                "  jc: 4\n")
        up, port = monitor.parse_awg_show(text)
        self.assertTrue(up)
        self.assertEqual(port, 46102)

    def test_awg_show_empty(self):
        self.assertEqual(monitor.parse_awg_show(""), (False, None))

    def test_inspect_status(self):
        running, status, n = monitor.parse_inspect_status(
            {"State": {"Running": True, "Status": "running", "RestartCount": 3}})
        self.assertEqual((running, status, n), (True, "running", 3))

    def test_probe_local_happy_path(self):
        inspect = json.dumps([{"State": {"Running": True, "Status": "running",
                                          "RestartCount": 0}}])
        show = "interface: awg0\n  listening port: 46102\n"

        def runner(argv):
            if argv[:2] == ["docker", "inspect"]:
                return inspect, "", 0
            return show, "", 0

        s = monitor.probe_local(runner, cfg())
        self.assertEqual(s.health, "ok")
        self.assertEqual(s.listen_port, 46102)
        self.assertEqual(s.restart_count, 0)

    def test_probe_local_missing_container(self):
        def runner(argv):
            return "", "Error: No such object: amnezia-awg2", 1
        s = monitor.probe_local(runner, cfg())
        self.assertEqual(s.health, "missing")


class TestLocalStateMachine(unittest.TestCase):

    def test_one_alert_on_failure_no_spam(self):
        rt = monitor.Runtime()
        c = cfg()
        a1 = monitor.tick_local(1000, c, rt, snap(running=False, status="exited", iface_up=False))
        self.assertEqual(len(a1), 1)
        self.assertEqual(a1[0].kind, "fail")
        self.assertIn("не запущен", a1[0].text)
        # тот же статус 60 секунд спустя — тишина
        a2 = monitor.tick_local(1060, c, rt, snap(running=False, status="exited", iface_up=False))
        self.assertEqual(a2, [])

    def test_recovery_includes_downtime(self):
        rt = monitor.Runtime()
        c = cfg()
        monitor.tick_local(1000, c, rt, snap(running=False, iface_up=False, status="exited"))
        rt.local_msg_id = 42
        rec = monitor.tick_local(1180, c, rt, snap())
        self.assertEqual(len(rec), 1)
        self.assertEqual(rec[0].kind, "recover")
        self.assertEqual(rec[0].downtime_sec, 180)
        self.assertIn("3 мин", rec[0].text)
        self.assertEqual(rec[0].edit_message_id, 42)

    def test_restart_count_is_edge_triggered(self):
        rt = monitor.Runtime(last_restart_count=0, local_health="ok")
        c = cfg()
        a1 = monitor.tick_local(1000, c, rt, snap(restart_count=1))
        kinds = [a.kind for a in a1]
        self.assertIn("event", kinds)
        self.assertTrue(any("перезапустился" in a.text for a in a1))
        # повтор с тем же счётчиком — без события
        a2 = monitor.tick_local(1060, c, rt, snap(restart_count=1))
        self.assertFalse(any(a.key == "restart" for a in a2))

    def test_health_change_edits_existing_alert(self):
        rt = monitor.Runtime()
        c = cfg()
        monitor.tick_local(1000, c, rt, snap(running=False, iface_up=False, status="exited"))
        rt.local_msg_id = 7
        nxt = monitor.tick_local(1030, c, rt, snap(running=True, iface_up=False))
        self.assertEqual(len(nxt), 1)
        self.assertEqual(nxt[0].kind, "fail")
        self.assertEqual(nxt[0].edit_message_id, 7)
        self.assertIn("не поднят", nxt[0].text)

    def test_human_duration(self):
        self.assertEqual(monitor.human_duration(45), "45 с")
        self.assertEqual(monitor.human_duration(180), "3 мин")
        self.assertEqual(monitor.human_duration(3660), "1 ч 1 мин")


class TestRuStateMachine(unittest.TestCase):

    def _fail(self):
        return {n: [{"error": "Connection refused"}] for n in ("ru1", "ru2", "ru3")}

    def _ok(self):
        return {n: [{"address": "x", "timeout": 1}] for n in ("ru1", "ru2", "ru3")}

    def test_alert_only_after_two_consecutive_failures(self):
        rt = monitor.Runtime()
        c = cfg(ru_consecutive=2, ru_threshold="most")
        a1 = monitor.tick_ru(1000, c, rt, self._fail(), "198.51.100.235")
        self.assertEqual(a1, [])
        self.assertFalse(rt.ru_alarm)
        a2 = monitor.tick_ru(1900, c, rt, self._fail(), "198.51.100.235")
        self.assertEqual(len(a2), 1)
        self.assertEqual(a2[0].kind, "fail")
        self.assertTrue(rt.ru_alarm)
        # третий отказ — без нового письма
        a3 = monitor.tick_ru(2800, c, rt, self._fail(), "198.51.100.235")
        self.assertEqual(a3, [])

    def test_broken_streak_resets(self):
        rt = monitor.Runtime()
        c = cfg(ru_consecutive=2)
        monitor.tick_ru(1000, c, rt, self._fail(), "h")
        monitor.tick_ru(1900, c, rt, self._ok(), "h")
        self.assertEqual(rt.ru_fail_streak, 0)
        a = monitor.tick_ru(2800, c, rt, self._fail(), "h")
        self.assertEqual(a, [])   # снова только первый из двух

    def test_ru_recovery_downtime(self):
        rt = monitor.Runtime()
        c = cfg(ru_consecutive=2)
        monitor.tick_ru(1000, c, rt, self._fail(), "h")
        monitor.tick_ru(1900, c, rt, self._fail(), "h")
        rt.ru_msg_id = 99
        rec = monitor.tick_ru(2800, c, rt, self._ok(), "h")
        self.assertEqual(len(rec), 1)
        self.assertEqual(rec[0].kind, "recover")
        # простой от первого отказа серии (t=1000)
        self.assertEqual(rec[0].downtime_sec, 1800)
        self.assertIn("30 мин", rec[0].text)
        self.assertEqual(rec[0].edit_message_id, 99)
        self.assertFalse(rt.ru_alarm)


class TestConfigAndRuntimeIO(unittest.TestCase):

    def test_merge_config_defaults_and_clamp(self):
        c = monitor.merge_config({"local_interval_sec": 5, "ru_threshold": "nope"})
        self.assertEqual(c["local_interval_sec"], 15)
        self.assertEqual(c["ru_threshold"], "most")
        self.assertTrue(c["local_enabled"])
        self.assertEqual(c["expected_port"], 46102)

    def test_runtime_roundtrip(self):
        rt = monitor.Runtime(local_health="stopped", local_since=1.5, ru_fail_streak=2)
        d = tempfile.mkdtemp()
        path = os.path.join(d, "monitor_state.json")
        monitor.save_runtime(path, rt)
        back = monitor.load_runtime(path)
        self.assertEqual(back.local_health, "stopped")
        self.assertEqual(back.ru_fail_streak, 2)
        os.remove(path)
        os.rmdir(d)



class TestRunRuCheckTickingClock(unittest.TestCase):

    def test_polls_until_nodes_respond(self):
        clock = {"t": 0}
        polls = {"n": 0}

        def now():
            return clock["t"]

        def http_get(url):
            if "check-udp?" in url:
                self.assertIn("198.51.100.235", url)
                self.assertIn("46102", url)
                self.assertIn("node=ru1.node.check-host.net", url)
                return {"ok": 1, "request_id": "abc"}
            polls["n"] += 1
            if polls["n"] < 2:
                return {"ru1": None}
            return {"ru1": [{"timeout": 1}]}

        def sleeper(sec):
            clock["t"] += sec

        result = monitor.run_ru_check(
            "198.51.100.235", 46102, ["ru1.node.check-host.net"],
            http_get=http_get, sleeper=sleeper, deadline_s=20, now=now,
        )
        self.assertEqual(result, {"ru1": [{"timeout": 1}]})
        self.assertGreaterEqual(polls["n"], 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
