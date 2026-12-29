# -*- coding: utf-8 -*-
"""Подтверждение установки AmneziaWG: пароль доходит до add_server; приписка про откат; текст ошибки в audit.log."""
from __future__ import annotations

import os
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("AWGBOT_TOKEN", "0:фальшивый-токен-для-тестов")

import awgctl
import servers
import test_servers as ts
import test_geo_install as tg
from awgctl import AwgError

HOST = "203.0.113.79"


class TestInstallConfirmPassword(tg.TestBotFlows):
    def _ask(self):
        """Дойти до вопроса «Установить AmneziaWG?» настоящим диалогом."""
        b = self.b
        calls = []
        real_like = tg.TestBotFlows._need

        def fake_add(target, password, name, flag="", progress=None, **kw):
            calls.append({"password": password, "install": kw.get("install", False),
                          "expect_fp": kw.get("expect_fp", "")})
            if not kw.get("install"):
                raise servers.NeedInstall(HOST, "SHA256:fp", ["docker", "amnezia-awg2"])
            return self.orig_add(target, password, name, flag, progress=progress, **kw)
        self.orig_add = self.orig[5]
        servers.add_server = fake_add
        b.PENDING[7] = {"what": "srv_pass", "mid": 100, "at": time.time(), "target": HOST,
                        "name": "NL", "flag": "🇳🇱"}
        b.on_text(self.msg(ts.PASSWORD, 4))
        self.assertIn("не найден контейнер", self.edits[-1])
        return calls

    def _confirm_cb(self):
        return [c for c in self.kb_cbs() if c.startswith("srv_inst:")][0]

    def test_confirm_passes_entered_password(self):
        b = self.b
        calls = self._ask()
        cb = self._confirm_cb()
        b.route(self.cb, 7, 100, cb)
        self.assertEqual(len(calls), 2)
        self.assertTrue(calls[1]["install"])
        self.assertEqual(calls[1]["password"], ts.PASSWORD)     # раньше сюда приходил None
        self.assertEqual(calls[1]["expect_fp"], "SHA256:fp")
        self.assertNotIn(7, b.PENDING)
        self.assertNotIn(ts.PASSWORD, "\n".join(self.edits))

    def test_double_press_starts_one_install(self):
        b = self.b
        calls = self._ask()
        cb = self._confirm_cb()
        b.route(self.cb, 7, 100, cb)
        b.route(self.cb, 7, 100, cb)
        self.assertEqual(len([c for c in calls if c["install"]]), 1)
        self.assertIn("устарело", self.edits[-1])

    def test_concurrent_double_press_starts_one_install(self):
        b = self.b
        calls = self._ask()
        cb = self._confirm_cb()
        gate = threading.Barrier(4)
        def press():
            gate.wait()
            b.route(self.cb, 7, 100, cb)
        ths = [threading.Thread(target=press) for _ in range(4)]
        for t in ths:
            t.start()
        for t in ths:
            t.join()
        self.assertEqual(len([c for c in calls if c["install"]]), 1)

    def test_cancel_and_expiry_still_forget_password(self):
        b = self.b
        self._ask()
        p = b.PENDING[7]
        b.route(self.cb, 7, 100, "srv_cancel")
        self.assertNotIn("password", p)
        self._ask()
        p = b.PENDING[7]
        b._install_expired(7, p["tok"], 7, 100)
        self.assertNotIn("password", p)
        self.assertNotIn(7, b.PENDING)


class RollbackConn(tg.MissingConn):
    def __init__(self, *a, fail_on=None, undo_fails=False, **kw):
        super().__init__(*a, **kw)
        self.fail_at, self.undo_fails = fail_on, undo_fails

    def run(self, cmd, stdin=None, timeout=60):
        if self.fail_at and self.fail_at in cmd:
            self.cmds.append((cmd, stdin))
            return "", "boom", 1
        if self.undo_fails and cmd.startswith("rm -f /usr/local/bin/awgbot-remote"):
            self.cmds.append((cmd, stdin))
            return "", "cannot remove", 1
        return super().run(cmd, stdin, timeout)


class TestRollbackNote(ts.Base):
    def _fail(self, **kw):
        servers.init_servers()
        with self.assertRaises(AwgError) as cm:
            servers.add_server("203.0.113.7", ts.PASSWORD, "A", connect=lambda *a: RollbackConn(*a, docker=True, **kw))
        return cm.exception

    def test_failure_before_changes_has_no_rollback_note(self):
        import bot
        def boom(*a):
            raise AwgError("Не удалось подключиться к 203.0.113.7:22: SSHException")
        servers.init_servers()
        with self.assertRaises(AwgError) as cm:
            servers.add_server("203.0.113.7", ts.PASSWORD, "A", connect=boom)
        self.assertEqual(bot.rollback_note(cm.exception), "")
        e = self._fail(fail_on="docker inspect")
        self.assertEqual(e.rollback, "none")
        self.assertEqual(bot.rollback_note(e), "")

    def test_wrapper_failure_rolled_back(self):
        import bot
        e = self._fail(fail_on="cat > /usr/local/bin/awgbot-remote.new")
        self.assertEqual(e.rollback, "done")
        self.assertIn("откатил", bot.rollback_note(e))

    def test_failed_rollback_is_not_claimed_as_success(self):
        import bot
        e = self._fail(fail_on="cat > /usr/local/bin/awgbot-remote.new", undo_fails=True)
        self.assertEqual(e.rollback, "failed")
        note = bot.rollback_note(e)
        self.assertNotIn("откатил.", note)
        self.assertIn("не удалось", note)

    def test_install_leftovers_are_partial(self):
        import bot
        servers.init_servers()
        def installer(conn, say, undo, changes=None):
            changes["started"] = True
            changes["untracked"] = True
            undo.append("docker rm -f amnezia-awg2")
            conn.has = True
            return {"port": 40000, "created": True}
        with self.assertRaises(AwgError) as cm:
            servers.add_server("203.0.113.7", ts.PASSWORD, "A", install=True, installer=installer,
                               connect=lambda *a: RollbackConn(*a, docker=False, fail_on="grep -qF"))
        self.assertEqual(cm.exception.rollback, "partial")
        self.assertIn("не всё", bot.rollback_note(cm.exception))


class TestAuditDetail(ts.Base):
    def test_connect_error_detail_in_audit_without_password(self):
        import paramiko
        servers.init_servers()
        pw = ts.PASSWORD
        def boom(*a):
            err = AwgError("Не удалось подключиться к 203.0.113.7:22: SSHException")
            err.detail = servers._exc_detail(paramiko.SSHException("No authentication methods available " + pw), pw)
            raise err
        with self.assertRaises(AwgError):
            servers.add_server("203.0.113.7", pw, "A", connect=boom)
        with open(awgctl.AUDIT_PATH, encoding="utf-8") as f:
            log = f.read()
        self.assertIn("SSHException: No authentication methods available", log)
        self.assertNotIn(pw, log)

    def test_detail_is_short_and_one_line(self):
        d = servers._exc_detail(Exception("a\nb   c " + "x" * 500))
        self.assertNotIn("\n", d)
        self.assertLessEqual(len(d), 200)

    def test_real_paramiko_none_password_detail(self):
        # без сети: проверяем только формат текста на исключении paramiko
        import paramiko
        self.assertEqual(servers._exc_detail(paramiko.SSHException("No authentication methods available")),
                         "SSHException: No authentication methods available")


if __name__ == "__main__":
    unittest.main()
