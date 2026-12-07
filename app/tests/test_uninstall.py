# -*- coding: utf-8 -*-
"""«🧨 Удалить вместе с Amnezia»: операция uninstall-amnezia в обёртке (docker
подменён симуляцией), servers.uninstall_amnezia и экраны бота. На настоящие
серверы эти тесты не ходят."""
import importlib.machinery
import importlib.util
import io
import json
import os
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("AWGBOT_TOKEN", "0:фальшивый-токен-для-тестов")

import awgctl
import fixtures
import servers
import test_servers as ts
from awgctl import AwgError

REPO_WRAPPER = ts.REPO_WRAPPER


def load_wrapper():
    loader = importlib.machinery.SourceFileLoader("awr_u", REPO_WRAPPER)
    spec = importlib.util.spec_from_loader("awr_u", loader)
    w = importlib.util.module_from_spec(spec)
    loader.exec_module(w)
    return w


class FakeDocker:
    """Минимальная симуляция docker: контейнер, образы, сети, чужие контейнеры."""

    def __init__(self, root, running=True, mounts=None, fail=None, other_mounts=None):
        self.root = root
        self.calls = []
        self.fail = fail or {}                    # «rm» → текст ошибки
        self.container = {"Id": "c0ffee" * 10 + "abcd", "State": {"Running": running},
                          "Config": {"Image": "amnezia-awg2"}, "Image": "sha256:img1",
                          "HostConfig": {"PortBindings": {"36747/udp": [{"HostPort": "36747"}]}},
                          "NetworkSettings": {"Networks": {"amnezia-dns-net": {}, "bridge": {}}},
                          "Mounts": [{"Type": "bind", "Source": s} for s in (mounts or [])]
                          + [{"Type": "bind", "Source": "/lib/modules"}]}
        self.images = {"amnezia-awg2", "sha256:img1", "amneziavpn/amneziawg-go:3.1", "amnezia-awg2:old",
                       "unrelated/app:1"}
        self.networks = {"amnezia-dns-net"}
        self.other = [{"Id": "oth1" * 16, "Mounts": [{"Source": s} for s in (other_mounts or [])]}]

    def __call__(self, args, timeout=60):
        self.calls.append(list(args))
        a = list(args)
        if a[:2] == ["container", "inspect"] and len(a) == 3:
            if self.container is None:
                return 1, "", "Error: No such container: amnezia-awg2"
            return 0, json.dumps([self.container]), ""
        if a[:3] == ["container", "inspect", "-f"]:
            ids = a[4:]
            return 0, "".join(m["Source"] + "\n" for o in self.other if o["Id"] in ids for m in o["Mounts"]), ""
        if a[0] == "ps":
            rows = [(o["Id"], o.get("Name", "other")) for o in self.other]
            rows += [(self.container["Id"], "amnezia-awg2")] if self.container else []
            return 0, "".join("%s %s\n" % r for r in rows), ""
        if a[0] == "stop":
            if "stop" in self.fail:
                return 1, "", self.fail["stop"]
            self.container["State"]["Running"] = False
            return 0, "", ""
        if a[0] == "rm":
            if "rm" in self.fail:
                return 1, "", self.fail["rm"]
            if self.container["State"]["Running"]:
                return 1, "", "cannot remove a running container"
            self.container = None
            return 0, "", ""
        if a[:2] == ["image", "ls"]:
            return 0, "".join((i if ":" in i and not i.startswith("sha") else i + ":latest") + "\n"
                              for i in sorted(self.images) if not i.startswith("sha")), ""
        if a[:2] == ["image", "inspect"]:
            return (0 if a[2] in self.images else 1), "", ""
        if a[0] == "rmi":
            if a[1] == "sha256:img1" and getattr(self, "multi", False):
                if any(i.startswith("amnezia-awg2:") for i in self.images):
                    return 1, "", "Error: image is referenced in multiple repositories"
                self.images.discard("sha256:img1")
                return 0, "", ""
            if "rmi" in self.fail and a[1] == "amnezia-awg2":
                return 1, "", self.fail["rmi"]
            if a[1] not in self.images:
                return 1, "", "Error: No such image: %s" % a[1]
            if a[1] == "amnezia-awg2":
                self.images -= {"amnezia-awg2", "sha256:img1"}
            else:
                self.images.discard(a[1])
            return 0, "", ""
        if a[:2] == ["network", "rm"]:
            if "network" in self.fail:
                return 1, "", self.fail["network"]
            if a[2] not in self.networks:
                return 1, "", "Error: No such network: %s" % a[2]
            self.networks.discard(a[2])
            return 0, "", ""
        raise AssertionError("неожиданная команда docker: %r" % a)


class WrapperBase(unittest.TestCase):
    def setUp(self):
        self.w = load_wrapper()
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.root = os.path.join(self.d, "opt", "amnezia")
        os.makedirs(os.path.join(self.root, "amnezia-awg2"))
        with open(os.path.join(self.root, "amnezia-awg2", "Dockerfile"), "w") as f:
            f.write("FROM x\n")
        self.outside = os.path.join(self.d, "precious")
        os.makedirs(self.outside)
        open(os.path.join(self.outside, "keep.txt"), "w").write("x")
        self.w.AMNEZIA_ROOT = self.root
        self.w.LOG = os.path.join(self.d, "log")
        self.w.iptables_lines = lambda port: []
        self.fd = None

    def use(self, **kw):
        self.fd = FakeDocker(self.root, **kw)
        self.w.dock = self.fd
        return self.fd

    def run_op(self, op):
        os.environ["SSH_ORIGINAL_COMMAND"] = op
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = self.w.main()
        return rc, buf.getvalue()

    def tearDown(self):
        import shutil
        shutil.rmtree(self.d, ignore_errors=True)
        os.environ.pop("SSH_ORIGINAL_COMMAND", None)


class TestWrapperUninstall(WrapperBase):
    def test_classify(self):
        w = self.w
        self.assertEqual(w.classify("uninstall-amnezia")[0], "uninstall-amnezia")
        self.assertEqual(w.classify("uninstall-amnezia-plan")[0], "uninstall-amnezia-plan")
        for bad in ("uninstall-amnezia ; id", "uninstall-amnezia /", "uninstall", "uninstall-amnezia-plan x",
                    "exec uninstall-amnezia", "uninstall-amnezia\n"):
            with self.assertRaises(w.Denied):
                w.classify(bad)

    def test_safe_dir(self):
        w, r = self.w, self.root
        self.assertEqual(w.safe_amnezia_dir(os.path.join(r, "amnezia-awg2")), (True, ""))
        for bad in ("", None, "/", r, r + "/", self.outside, "/etc", "/lib/modules", r + "/../precious",
                    r + "/a/b/c", r + "/amnezia-awg2/..", r + "/nope", "relative/path", r + "/a b"):
            self.assertFalse(w.safe_amnezia_dir(bad)[0], bad)
        os.symlink(self.outside, os.path.join(r, "link"))
        self.assertEqual(w.safe_amnezia_dir(os.path.join(r, "link")), (False, "симлинк"))

    def test_full_uninstall(self):
        fd = self.use(mounts=[os.path.join(self.root, "amnezia-awg2")])
        rc, out = self.run_op("uninstall-amnezia")
        self.assertEqual(rc, 0, out)
        self.assertIn("STEP container OK", out)
        self.assertIn("STEP image OK", out)
        self.assertIn("STEP image:amnezia-awg2:old OK", out)
        self.assertIn("STEP image:amneziavpn/amneziawg-go:3.1 OK", out)
        self.assertNotIn("unrelated", out)
        self.assertEqual(fd.images, {"unrelated/app:1"})
        self.assertIn("STEP network OK", out)
        self.assertIn("RESULT ok", out)
        self.assertIsNone(fd.container)
        self.assertFalse(os.path.exists(os.path.join(self.root, "amnezia-awg2")))
        self.assertFalse(os.path.exists(self.root))               # пустой /opt/amnezia убран
        self.assertTrue(os.path.exists(os.path.join(self.outside, "keep.txt")))
        # порядок: stop → rm → rmi; /lib/modules не тронут
        verbs = [c[0] for c in fd.calls if c[0] in ("stop", "rm", "rmi")]
        self.assertEqual(verbs[:3], ["stop", "rm", "rmi"])
        log = open(self.w.LOG).read()
        self.assertIn("UNINSTALL start", log)
        self.assertIn("UNINSTALL done ok", log)
        self.assertNotIn("lib/modules", out.replace("PLAN", ""))

    def test_image_with_several_tags_is_removed_after_the_tags(self):
        fd = self.use()
        fd.multi = True
        fd.container["Config"]["Image"] = "sha256:img1"
        fd.images = {"sha256:img1", "amnezia-awg2:old", "amnezia-awg2:latest"}
        rc, out = self.run_op("uninstall-amnezia")
        self.assertEqual(rc, 0, out)
        self.assertIn("STEP image OK", out)
        self.assertIn("STEP image:amnezia-awg2:old OK", out)
        self.assertEqual(fd.images, set())

    def test_plan_is_read_only(self):
        fd = self.use()
        rc, out = self.run_op("uninstall-amnezia-plan")
        self.assertEqual(rc, 0)
        self.assertIn("PLAN container running", out)
        self.assertIn("PLAN dir %s" % os.path.join(self.root, "amnezia-awg2"), out)
        self.assertIn("PLAN port 36747", out)
        self.assertIn("PLAN network amnezia-dns-net", out)
        self.assertNotIn("/lib/modules", out)
        self.assertTrue(os.path.isdir(os.path.join(self.root, "amnezia-awg2")))
        self.assertFalse([c for c in fd.calls if c[0] in ("stop", "rm", "rmi", "network")])

    def test_container_rm_failure_stops_everything(self):
        fd = self.use(fail={"rm": "device busy"})
        rc, out = self.run_op("uninstall-amnezia")
        self.assertEqual(rc, 3)
        self.assertIn("STEP container FAIL", out)
        self.assertIn("RESULT partial", out)
        self.assertNotIn("STEP image", out)
        self.assertTrue(os.path.isdir(os.path.join(self.root, "amnezia-awg2")))   # каталог не тронут
        self.assertFalse([c for c in fd.calls if c[0] == "rmi"])

    def test_image_failure_is_partial_but_continues(self):
        fd = self.use(fail={"rmi": "image is being used by container xyz"})
        rc, out = self.run_op("uninstall-amnezia")
        self.assertEqual(rc, 3)
        self.assertIn("STEP container OK", out)
        self.assertIn("STEP image FAIL", out)
        self.assertIn("being used", out)
        self.assertFalse(os.path.exists(os.path.join(self.root, "amnezia-awg2")))
        self.assertIsNone(fd.container)

    def test_absent_container_is_idempotent(self):
        fd = self.use()
        fd.container = None
        rc, out = self.run_op("uninstall-amnezia")
        self.assertEqual(rc, 0, out)
        self.assertIn("STEP container SKIP", out)
        self.assertFalse(os.path.exists(os.path.join(self.root, "amnezia-awg2")))   # стандартный каталог сносится и так
        rc, out = self.run_op("uninstall-amnezia")                                  # повторный запуск безопасен
        self.assertEqual(rc, 0, out)

    def test_other_container_dir_and_system_mounts_kept(self):
        shared = os.path.join(self.root, "shared")
        os.makedirs(shared)
        self.use(mounts=[shared, os.path.join(self.root, "amnezia-awg2")], other_mounts=[shared])
        rc, out = self.run_op("uninstall-amnezia")
        self.assertEqual(rc, 0, out)
        self.assertIn("KEEP им пользуется другой контейнер", out)
        self.assertTrue(os.path.isdir(shared))
        self.assertFalse(os.path.exists(os.path.join(self.root, "amnezia-awg2")))
        self.assertTrue(os.path.isdir(self.root))                  # не пустой — остаётся

    def test_helper_container_mount_is_not_a_conflict(self):
        d = os.path.join(self.root, "amnezia-awg2")
        fd = self.use(mounts=[d], other_mounts=[d])
        fd.other[0]["Name"] = "awgbot-uninstall-helper"
        os.environ["AWGBOT_IGNORE_CONTAINERS"] = "awgbot-uninstall-helper"
        try:
            rc, out = self.run_op("uninstall-amnezia")
        finally:
            os.environ.pop("AWGBOT_IGNORE_CONTAINERS")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("другой контейнер", out)
        self.assertFalse(os.path.exists(d))

    def test_mount_outside_or_root_never_removed(self):
        open(os.path.join(self.root, "other-product.txt"), "w").write("x")
        self.use(mounts=[self.outside, self.root, "/", ""])
        rc, out = self.run_op("uninstall-amnezia")
        self.assertTrue(os.path.exists(os.path.join(self.root, "other-product.txt")))
        self.assertTrue(os.path.exists(os.path.join(self.outside, "keep.txt")))
        self.assertTrue(os.path.isdir(self.root))
        self.assertNotIn("dir:/ ", out)

    def test_symlink_mount_not_followed(self):
        os.symlink(self.outside, os.path.join(self.root, "evil"))
        self.use(mounts=[os.path.join(self.root, "evil")])
        rc, out = self.run_op("uninstall-amnezia")
        self.assertIn("симлинк", out)
        self.assertTrue(os.path.exists(os.path.join(self.outside, "keep.txt")))

    def test_leftover_firewall_rules_reported_not_deleted(self):
        self.use()
        self.w.iptables_lines = lambda port: ["-A INPUT -p udp --dport %s -j ACCEPT" % port]
        rc, out = self.run_op("uninstall-amnezia")
        self.assertIn("STEP firewall KEEP", out)
        self.assertEqual(rc, 0)

    def test_network_in_use_is_kept(self):
        self.use(fail={"network": "network amnezia-dns-net has active endpoints"})
        rc, out = self.run_op("uninstall-amnezia")
        self.assertIn("STEP network KEEP", out)
        self.assertEqual(rc, 0)

    def test_docker_missing_is_fail_not_absent(self):
        self.w.dock = lambda a, timeout=60: (127, "", "docker не запускается: [Errno 2] No such file or directory: 'docker'")
        rc, out = self.run_op("uninstall-amnezia")
        self.assertEqual(rc, 3)
        self.assertIn("STEP container FAIL", out)
        self.assertNotIn("SKIP", out)

    def test_inspect_error_is_fail_before_any_change(self):
        fd = self.use()
        orig = fd.__call__
        self.w.dock = lambda a, timeout=60: (1, "", "Cannot connect to the Docker daemon") if a[0] == "container" else orig(a, timeout)
        rc, out = self.run_op("uninstall-amnezia")
        self.assertEqual(rc, 3)
        self.assertIn("STEP container FAIL", out)
        self.assertTrue(os.path.isdir(os.path.join(self.root, "amnezia-awg2")))


class TestLocalHelperCommand(unittest.TestCase):
    """Как бот запускает обёртку на своём же сервере: одноразовый контейнер."""

    def setUp(self):
        self.calls = []
        self.orig = awgctl.subprocess.run

        def run(argv, **kw):
            self.calls.append(argv)
            if argv[:2] == ["docker", "inspect"]:
                return types.SimpleNamespace(returncode=0, stdout=b"awgbot\n", stderr=b"")
            if self.fail_mount and "--mount" in argv:
                return types.SimpleNamespace(returncode=125, stdout=b"",
                                             stderr=b"invalid mount config: bind source path does not exist: /opt/amnezia")
            return types.SimpleNamespace(returncode=0, stdout=b"RESULT ok\n", stderr=b"")
        awgctl.subprocess.run = run
        self.fail_mount = False

    def tearDown(self):
        awgctl.subprocess.run = self.orig

    def test_command_shape(self):
        out, err, rc = awgctl.local_wrapper_run("uninstall-amnezia")
        argv = self.calls[-1]
        self.assertEqual(rc, 0)
        self.assertEqual(argv[:3], ["docker", "run", "--rm"])
        self.assertIn("SSH_ORIGINAL_COMMAND=uninstall-amnezia", argv)
        self.assertIn("awgbot", argv)
        self.assertNotIn("--privileged", argv)
        self.assertNotIn("--network", argv)
        mounts = [argv[i + 1] for i, a in enumerate(argv) if a in ("-v", "--mount")]
        self.assertEqual(sorted(mounts), sorted(["/var/run/docker.sock:/var/run/docker.sock",
                                                 "type=bind,source=/opt/amnezia,target=/opt/amnezia"]))

    def test_no_host_dir_creation_and_fallback(self):
        self.fail_mount = True
        out, err, rc = awgctl.local_wrapper_run("uninstall-amnezia-plan")
        self.assertEqual(rc, 0)
        last = self.calls[-1]
        self.assertNotIn("--mount", last)
        self.assertNotIn("/opt/amnezia:/opt/amnezia", " ".join(last))

    def test_only_uninstall_ops(self):
        for bad in ("revoke x", "exec rm -rf /", "uninstall-amnezia;id", ""):
            with self.assertRaises(AwgError):
                awgctl.local_wrapper_run(bad)
        self.assertEqual(self.calls, [])


# --------------------------------------------------------------------------
# бот
# --------------------------------------------------------------------------

UNINST_OK = """STEP container OK amnezia-awg2 остановлен и удалён
STEP image OK образ amnezia-awg2 удалён
STEP dir:/opt/amnezia/amnezia-awg2 OK каталог удалён
STEP network OK сеть amnezia-dns-net удалена
STEP firewall OK правил с портом 36747 не осталось
RESULT ok
"""


class BotBase(ts.Base):
    def setUp(self):
        super().setUp()
        servers.init_servers()
        servers.add_server("203.0.113.7", ts.PASSWORD, "Амстердам", "🇳🇱", connect=lambda *a: ts.FakeConn(*a))
        self.k = "s203_0_113_7"
        self.ops = []
        self.reply = {"uninstall-amnezia": (UNINST_OK, "", 0),
                      "uninstall-amnezia-plan": ("PLAN container running\nPLAN image amnezia-awg2\nPLAN port 40000\n"
                                                 "PLAN dir /opt/amnezia/amnezia-awg2\nPLAN network amnezia-dns-net\n", "", 0)}
        def rexec(t, op, stdin=None, check=True, timeout=None):
            self.ops.append(op)
            if op in self.reply:
                r = self.reply[op]
                if isinstance(r, Exception):
                    raise r
                return r
            if op.startswith("exec cat"):
                return fixtures.AWG2_CONF, "", 0
            if op.startswith("revoke"):
                return "revoked 1\n", "", 0
            return "[]", "", 0
        awgctl.rexec = rexec


class TestUninstallLogic(BotBase):
    def state(self):
        return {"clients": {"PUBX": {"tunnel": self.k, "name": "Ната"}, "PUBF": {"tunnel": "awg2", "name": "Ф"}}}

    def test_success_deletes_everything_and_does_not_restore(self):
        state = self.state()
        awgctl._save_disabled({self.k: {"PUBD": {"ip": "10.8.1.9"}}})
        # старый архив от «только отключить» — тоже не должен воскреснуть
        os.makedirs(servers.removed_dir())
        old = os.path.join(servers.removed_dir(), "203.0.113.7-20260101-000000.json")
        json.dump({"key": self.k, "clients": {"PUBOLD": {"tunnel": self.k}}}, open(old, "w"))
        res = servers.uninstall_amnezia(state, self.k)
        self.assertTrue(res["removed"] and res["revoked"])
        self.assertEqual(res["deleted_clients"], 1)
        self.assertEqual(res["remaining"], [])
        self.assertEqual([o for o in self.ops if o in ("uninstall-amnezia", "revoke " + ts.PUB.split()[1])],
                         ["uninstall-amnezia", "revoke " + ts.PUB.split()[1]])     # снос ДО отзыва ключа
        self.assertNotIn(self.k, awgctl.TUNNELS)
        self.assertEqual(list(state["clients"]), ["PUBF"])
        self.assertNotIn(self.k, awgctl.load_disabled())
        self.assertIsNone(servers.find_archive("203.0.113.7"))
        self.assertTrue(os.path.exists(old + ".deleted"))
        # тот же IP заново: записи не возвращаются
        servers.add_server("203.0.113.7", ts.PASSWORD, "Амстердам", "🇳🇱", connect=lambda *a: ts.FakeConn(*a))
        self.assertIsNone(servers.find_archive("203.0.113.7"))
        self.assertNotIn("PUBX", state["clients"])
        self.assertNotIn("PUBOLD", state["clients"])
        self.assertNotIn(self.k, awgctl.load_disabled())

    def test_container_not_removed_keeps_server_and_key(self):
        self.reply["uninstall-amnezia"] = ("STEP container FAIL docker rm: device busy\nRESULT partial\n", "", 3)
        state = self.state()
        res = servers.uninstall_amnezia(state, self.k)
        self.assertFalse(res["removed"])
        self.assertIn(self.k, awgctl.TUNNELS)
        self.assertIn("PUBX", state["clients"])
        self.assertFalse([o for o in self.ops if o.startswith("revoke")])

    def test_partial_reports_what_remains(self):
        self.reply["uninstall-amnezia"] = (
            "STEP container OK ok\nSTEP image FAIL образ занят\nSTEP network KEEP сеть оставлена\n"
            "STEP firewall KEEP правила остались\nRESULT partial\n", "", 3)
        res = servers.uninstall_amnezia(self.state(), self.k)
        self.assertTrue(res["removed"])
        self.assertEqual(len(res["remaining"]), 3)
        self.assertIn("image — образ занят", res["remaining"])
        self.assertNotIn(self.k, awgctl.TUNNELS)

    def test_old_wrapper_changes_nothing(self):
        self.reply["uninstall-amnezia"] = ("", "awgbot-remote: denied: unknown op\n", 126)
        self.reply["uninstall-amnezia-plan"] = ("", "awgbot-remote: denied: unknown op\n", 126)
        state = self.state()
        with self.assertRaises(servers.OldWrapper):
            servers.uninstall_amnezia(state, self.k)
        with self.assertRaises(servers.OldWrapper):
            servers.uninstall_plan(self.k)
        self.assertIn(self.k, awgctl.TUNNELS)
        self.assertIn("PUBX", state["clients"])
        self.assertFalse([o for o in self.ops if o.startswith("revoke")])

    def test_plan_error_is_refused(self):
        self.reply["uninstall-amnezia-plan"] = ("PLAN error Cannot connect to the Docker daemon\nPLAN container absent\n", "", 0)
        with self.assertRaises(AwgError):
            servers.uninstall_plan(self.k)

    def test_unreachable_changes_nothing(self):
        self.reply["uninstall-amnezia"] = AwgError("Сервер недоступен")
        state = self.state()
        with self.assertRaises(AwgError):
            servers.uninstall_amnezia(state, self.k)
        self.assertIn(self.k, awgctl.TUNNELS)

    def test_revoke_failure_still_removes_and_says_so(self):
        orig = awgctl.rexec
        def rx(t, op, stdin=None, check=True, timeout=None):
            if op.startswith("revoke"):
                raise AwgError("ssh сломался")
            return orig(t, op, stdin, check, timeout)
        awgctl.rexec = rx
        res = servers.uninstall_amnezia(self.state(), self.k)
        self.assertTrue(res["removed"])
        self.assertFalse(res["revoked"])
        self.assertIn("сломался", res["revoke_error"])


class TestUninstallUI(BotBase):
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
                     b.bot.answer_callback_query)
        b.safe_edit = lambda chat, mid, text, kb: self.edits.append((text, kb))
        b.is_admin = b.is_owner = lambda uid: True
        b.save_state = lambda: None
        self.notified = []
        b.notify_admins = lambda *a, **k: self.notified.append(a[0])
        b.bot.answer_callback_query = lambda *a, **k: None
        self.cb = types.SimpleNamespace(id="1", from_user=types.SimpleNamespace(id=7))
        b.STATE.setdefault("clients", {})
        b.STATE["clients"]["PUBX"] = {"tunnel": self.k, "name": "Ната"}

    def tearDown(self):
        b = self.b
        (b.safe_edit, b.is_admin, b.is_owner, b.save_state, b.notify_admins,
         b.bot.answer_callback_query) = self.orig
        b.STATE["clients"].pop("PUBX", None)
        b.PENDING.clear()
        b.SRV_BUSY.clear()
        super().tearDown()

    def buttons(self, kb):
        return [(x.text, x.callback_data) for row in kb.keyboard for x in row]

    def test_two_choices_then_danger_screen_then_execute(self):
        b = self.b
        b.route(self.cb, 7, 100, "srv_rm1:" + self.k)
        text, kb = self.edits[-1]
        self.assertEqual([c for _, c in self.buttons(kb)],
                         ["srv_rm2:" + self.k, "srv_rm3:" + self.k, "srv"])
        self.assertIn("Только отключить", self.buttons(kb)[0][0])
        self.assertIn("Удалить вместе с Amnezia", self.buttons(kb)[1][0])
        self.assertEqual(self.ops, [])
        b.route(self.cb, 7, 100, "srv_rm3:" + self.k)
        text, kb = self.edits[-1]
        for frag in ("amnezia-awg2", "ВСЕ клиенты", "необратимо", "/opt/amnezia/amnezia-awg2", "образ"):
            self.assertIn(frag, text)
        self.assertEqual([c for _, c in self.buttons(kb)], ["srv_rm4:" + self.k, "srv"])
        self.assertNotIn("uninstall-amnezia", self.ops)               # только план
        self.assertIn(self.k, awgctl.TUNNELS)
        b.route(self.cb, 7, 100, "srv_rm4:" + self.k)
        self.assertNotIn(self.k, awgctl.TUNNELS)
        self.assertNotIn("PUBX", b.STATE["clients"])
        self.assertIn("Amnezia на сервере", self.edits[-1][0])
        self.assertIn("удалена", self.edits[-1][0])
        self.assertTrue(any("Amnezia" in n for n in self.notified))

    def test_old_wrapper_offers_update_and_changes_nothing(self):
        b = self.b
        self.reply["uninstall-amnezia-plan"] = ("", "denied", 126)
        b.route(self.cb, 7, 100, "srv_rm3:" + self.k)
        text, kb = self.edits[-1]
        self.assertIn("старая", text)
        self.assertEqual(self.buttons(kb)[0][1], "srv_upd:" + self.k)
        self.assertIn(self.k, awgctl.TUNNELS)
        b.route(self.cb, 7, 100, "srv_upd:" + self.k)
        self.assertEqual(b.PENDING[7]["what"], "srv_pass")
        self.assertTrue(b.PENDING[7]["update"])
        self.assertEqual(b.PENDING[7]["target"], "root@203.0.113.7")

    def test_partial_failure_message_lists_remains(self):
        b = self.b
        self.reply["uninstall-amnezia"] = ("STEP container OK ok\nSTEP image FAIL образ занят\nRESULT partial\n", "", 3)
        b.route(self.cb, 7, 100, "srv_rm4:" + self.k)
        text = self.edits[-1][0]
        self.assertIn("Осталось на сервере", text)
        self.assertIn("образ занят", text)
        self.assertNotIn(self.k, awgctl.TUNNELS)

    def test_container_failure_keeps_server(self):
        b = self.b
        self.reply["uninstall-amnezia"] = ("STEP container FAIL busy\nRESULT partial\n", "", 3)
        b.route(self.cb, 7, 100, "srv_rm4:" + self.k)
        self.assertIn("снести не удалось", self.edits[-1][0])
        self.assertIn(self.k, awgctl.TUNNELS)
        self.assertIn("PUBX", b.STATE["clients"])

    def test_disconnect_only_still_works(self):
        b = self.b
        b.route(self.cb, 7, 100, "srv_rm2:" + self.k)
        self.assertNotIn(self.k, awgctl.TUNNELS)
        self.assertNotIn("uninstall-amnezia", self.ops)
        self.assertIsNotNone(servers.find_archive("203.0.113.7"))     # архив есть, как раньше

    def test_update_wrapper_password_flow(self):
        b = self.b
        calls = []
        orig_add = servers.add_server
        def fake_add(target, password, name, flag="", progress=None, update=False, key=None, **kw):
            calls.append((target, name, flag, update, key))
            return {"tunnel": awgctl.TUNNELS[self.k], "fingerprint": "x", "key_type": "k", "port": 1,
                    "peers": 0, "key_added": False}
        servers.add_server = fake_add
        orig_del = b.bot.delete_message
        b.bot.delete_message = lambda *a: None
        try:
            b.route(self.cb, 7, 100, "srv_upd:" + self.k)
            m = types.SimpleNamespace(text=ts.PASSWORD, message_id=5, from_user=types.SimpleNamespace(id=7),
                                      chat=types.SimpleNamespace(id=7))
            b.server_dialog(m, b.PENDING.pop(7))
        finally:
            servers.add_server = orig_add
            b.bot.delete_message = orig_del
        self.assertEqual(calls, [("root@203.0.113.7", "Амстердам", "🇳🇱", True, None)])
        self.assertIn("обновлена", self.edits[-1][0])
        self.assertNotIn(ts.PASSWORD, " ".join(t for t, _ in self.edits))


if __name__ == "__main__":
    unittest.main(verbosity=2)
