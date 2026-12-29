# -*- coding: utf-8 -*-
"""Обрыв SSH не шлёт оповещений, настоящие аварии туннеля остаются; короткий текст «Недоступен из РФ»."""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import monitor

RU = ("ru1.node.check-host.net", "ru2.node.check-host.net", "ru3.node.check-host.net")
HOST = "203.0.113.7"


def cfg(**kw):
    c = monitor.default_config()
    c["server"] = "🇱🇻 Латвия"
    c.update(kw)
    return c


def ok_snap():
    return monitor.LocalSnapshot(container_exists=True, running=True, status="running",
                                 restart_count=0, iface_up=True, listen_port=46102)


def ssh_down():
    return monitor.LocalSnapshot(unreachable=True,
                                 error="Сервер Латвия недоступен: ssh: connect to host %s port 22: "
                                       "Connection timed out" % HOST)


def stopped():
    return monitor.LocalSnapshot(container_exists=True, running=False, status="exited")


def run(rt, c, seq, t0=1000.0):
    out = []
    for i, s in enumerate(seq):
        out.append(monitor.tick_local(t0 + 60 * i, c, rt, s))
    return out


class TestSshUnreachableSilent(unittest.TestCase):
    def test_ssh_unreachable_and_its_recovery_are_not_sent(self):
        rt, c = monitor.Runtime(), cfg()
        res = run(rt, c, [ok_snap(), ssh_down(), ssh_down(), ssh_down(), ok_snap(), ok_snap()])
        self.assertEqual([a for tick in res for a in tick], [])
        self.assertEqual(rt.local_health, "ok")
        self.assertIsNone(rt.local_since)

    def test_single_blip_still_ignored(self):
        rt, c = monitor.Runtime(), cfg()
        res = run(rt, c, [ok_snap(), ssh_down(), ok_snap()])
        self.assertEqual([a for tick in res for a in tick], [])
        self.assertEqual(rt.local_health, "ok")

    def test_persisted_unreachable_then_ok_sends_no_recovery(self):
        # состояние, сохранённое старой версией: тревога «не отвечает по SSH» уже была отправлена
        rt = monitor.Runtime.from_json({"local_health": "unreachable", "local_since": 500.0,
                                        "local_msg_id": 261, "local_unreach_streak": 37})
        c = cfg()
        self.assertEqual(monitor.tick_local(1000.0, c, rt, ssh_down()), [])
        self.assertEqual(rt.local_health, "unreachable")
        self.assertEqual(monitor.tick_local(1060.0, c, rt, ok_snap()), [])
        self.assertEqual(rt.local_health, "ok")
        self.assertIsNone(rt.local_msg_id)

    def test_persisted_unreachable_then_stopped_raises_fresh_alert(self):
        rt = monitor.Runtime.from_json({"local_health": "unreachable", "local_since": 500.0,
                                        "local_msg_id": 261, "local_unreach_streak": 37})
        al = monitor.tick_local(1000.0, cfg(), rt, stopped())
        self.assertEqual(len(al), 1)
        self.assertEqual(al[0].kind, "fail")
        self.assertIn("не запущен", al[0].text)
        self.assertIsNone(al[0].edit_message_id)       # не правим старое сообщение про SSH
        self.assertEqual(rt.local_health, "stopped")

    def test_unreachable_then_stopped_raises_fresh_alert(self):
        rt, c = monitor.Runtime(), cfg()
        res = run(rt, c, [ok_snap(), ssh_down(), ssh_down(), stopped()])
        self.assertEqual(res[:3], [[], [], []])
        self.assertEqual(len(res[3]), 1)
        self.assertIn("не запущен", res[3][0].text)
        self.assertIsNone(res[3][0].edit_message_id)

    def test_stopped_then_unreachable_then_ok_closes_stopped_alert(self):
        rt, c = monitor.Runtime(), cfg()
        res = run(rt, c, [ok_snap(), stopped(), ssh_down(), ssh_down(), ssh_down()])
        self.assertEqual(len(res[1]), 1)
        self.assertIn("не запущен", res[1][0].text)
        self.assertEqual(res[2:], [[], [], []])
        self.assertEqual(rt.local_health, "stopped")    # обрыв SSH не перекрыл настоящую аварию
        rt.local_msg_id = 300
        al = monitor.tick_local(2000.0, c, rt, ok_snap())
        self.assertEqual(len(al), 1)
        self.assertEqual(al[0].kind, "recover")
        self.assertIn("снова в порядке", al[0].text)
        self.assertEqual(al[0].edit_message_id, 300)
        self.assertEqual(al[0].downtime_sec, 940)       # простой считается от начала stopped

    def test_ssh_blip_during_real_alert_does_not_change_it(self):
        rt, c = monitor.Runtime(), cfg()
        run(rt, c, [ok_snap(), stopped()])
        rt.local_msg_id = 301
        for s in (ssh_down(), stopped(), ssh_down()):
            self.assertEqual(monitor.tick_local(1500.0, c, rt, s), [])
            self.assertEqual(rt.local_health, "stopped")
            self.assertEqual(rt.local_msg_id, 301)

    def test_other_real_alerts_still_work(self):
        c = cfg()
        missing = monitor.LocalSnapshot(container_exists=False, error="No such object: amnezia-awg2")
        iface = monitor.LocalSnapshot(container_exists=True, running=True, status="running", iface_up=False)
        for s, word in ((missing, "не найден"), (iface, "не поднят")):
            rt = monitor.Runtime()
            al = monitor.tick_local(1.0, c, rt, s)
            self.assertEqual(len(al), 1, word)
            self.assertIn(word, al[0].text)
            rec = monitor.tick_local(2.0, c, rt, ok_snap())
            self.assertEqual([a.kind for a in rec], ["recover"])

    def test_check_failed_unchanged(self):
        rt, c = monitor.Runtime(), cfg()
        cf = monitor.LocalSnapshot(check_failed=True, error="ssh не запускается: [Errno 11]")
        res = run(rt, c, [ok_snap(), cf, cf, cf])
        self.assertEqual(res[:3], [[], [], []])
        self.assertEqual(len(res[3]), 1)
        self.assertIn("сама проверка не отработала", res[3][0].text)
        rec = monitor.tick_local(2000.0, c, rt, ok_snap())
        self.assertEqual([a.kind for a in rec], ["recover"])

    def test_check_failed_after_silent_unreachable_is_fresh(self):
        rt, c = monitor.Runtime(), cfg()
        cf = monitor.LocalSnapshot(check_failed=True, error="docker не запускается")
        run(rt, c, [ok_snap(), ssh_down(), ssh_down()])
        self.assertEqual(rt.local_health, "unreachable")
        got = []
        for i in range(3):
            got += monitor.tick_local(2000.0 + i, c, rt, cf)
        self.assertEqual(len(got), 1)
        self.assertIn("сама проверка не отработала", got[0].text)
        self.assertIsNone(got[0].edit_message_id)


class TestShortTcpFailText(unittest.TestCase):
    def _tcp_blocked(self):
        return {n: [{"error": "Connection timed out"}] for n in RU}

    def _ping_blocked(self):
        return {n: [[["TIMEOUT", 3.0003, HOST], ["TIMEOUT", 3.001, HOST]]] for n in RU}

    def test_exact_text(self):
        text = monitor.format_tcp_fail(self._tcp_blocked(), cfg(tcp_port=22), HOST, self._ping_blocked())
        self.assertEqual(text,
                         "🚨 <b>Недоступен из РФ: 203.0.113.7 · 🇱🇻 Латвия</b>\n"
                         "• ru1 — Connection timed out\n"
                         "• ru2 — Connection timed out\n"
                         "• ru3 — Connection timed out")

    def test_ping_only_shows_header_only(self):
        tcp = {n: None for n in RU}
        text = monitor.format_tcp_fail(tcp, cfg(tcp_port=22), HOST, self._ping_blocked())
        self.assertEqual(text, "🚨 <b>Недоступен из РФ: 203.0.113.7 · 🇱🇻 Латвия</b>")
        text = monitor.format_tcp_fail({}, cfg(tcp_port=22), HOST, self._ping_blocked())
        self.assertEqual(text, "🚨 <b>Недоступен из РФ: 203.0.113.7 · 🇱🇻 Латвия</b>")

    def test_error_text_is_escaped_and_only_failed_nodes_listed(self):
        tcp = {RU[0]: [{"error": "Connection timed out"}],
               RU[1]: [{"address": HOST, "time": 0.04}],
               RU[2]: [{"error": "<b>x</b> & refused"}]}
        text = monitor.format_tcp_fail(tcp, cfg(tcp_port=22), HOST)
        self.assertIn("• ru1 — Connection timed out", text)
        self.assertNotIn("ru2", text)
        self.assertIn("• ru3 — &lt;b&gt;x&lt;/b&gt; &amp; refused", text)

    def test_detection_unchanged_and_alert_uses_short_text(self):
        rt, c = monitor.Runtime(), cfg(tcp_port=22, ru_consecutive=2)
        udp = {n: [{"address": HOST, "timeout": 1}] for n in RU}
        self.assertEqual(monitor.tick_ru(1.0, c, rt, udp, HOST, self._tcp_blocked(), self._ping_blocked()), [])
        al = monitor.tick_ru(2.0, c, rt, udp, HOST, self._tcp_blocked(), self._ping_blocked())
        self.assertEqual(len(al), 1)
        self.assertEqual(rt.ru_cause, "tcp")
        self.assertEqual(al[0].text.splitlines()[0], "🚨 <b>Недоступен из РФ: 203.0.113.7 · 🇱🇻 Латвия</b>")
        self.assertNotIn("рукопожатие", al[0].text)
        self.assertNotIn("TIMEOUT", al[0].text)
        # одна живая нода — по-прежнему не блокировка
        rt2 = monitor.Runtime()
        tcp = dict(self._tcp_blocked())
        tcp[RU[1]] = [{"address": HOST, "time": 0.05}]
        for t in (1.0, 2.0, 3.0):
            self.assertEqual(monitor.tick_ru(t, c, rt2, udp, HOST, tcp, self._ping_blocked()), [])
        self.assertFalse(rt2.ru_alarm)


if __name__ == "__main__":
    unittest.main()
