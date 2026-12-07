# -*- coding: utf-8 -*-
import os, sys, unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ["AWGBOT_TOKEN"] = "0:фальшивый-токен-для-тестов"

try:
    import bot as botmod
except ImportError as e:
    raise unittest.SkipTest("bot.py не импортируется: %s" % e)


class TestMonitorMenu(unittest.TestCase):

    def test_owner_sees_monitor_button(self):
        botmod.STATE["owner"] = 66493882
        botmod.STATE["admins"] = [66493882]
        labels = []
        orig = botmod.safe_edit
        botmod.safe_edit = lambda chat, mid, text, kb: labels.extend(b.text for row in kb.keyboard for b in row)
        try:
            botmod.render_settings(1, 2, 66493882)
        finally:
            botmod.safe_edit = orig
        self.assertIn("📡 Мониторинг", labels)
        self.assertIn("👥 Доступ к боту", labels)

    def test_non_owner_admin_does_not_see_monitor(self):
        botmod.STATE["owner"] = 66493882
        botmod.STATE["admins"] = [66493882, 1]
        labels = []
        orig = botmod.safe_edit
        botmod.safe_edit = lambda chat, mid, text, kb: labels.extend(b.text for row in kb.keyboard for b in row)
        try:
            botmod.render_settings(1, 2, 1)
        finally:
            botmod.safe_edit = orig
        self.assertNotIn("📡 Мониторинг", labels)
        self.assertNotIn("👥 Доступ к боту", labels)

    def test_give_keyboard_still_has_qrvpn(self):
        labels = [b.text for row in botmod.give_keyboard("awg2", "abcd", "vpn").keyboard for b in row]
        self.assertTrue(any("QR" in x for x in labels))


class TestSendVpnQr(unittest.TestCase):

    def test_send_vpn_qr_sends_gif_animation(self):
        import fixtures, awgctl
        sent = {"animation": 0, "document": 0, "photo": 0, "names": []}

        class Dummy:
            def send_animation(self, chat_id, buf, caption=None, parse_mode=None):
                sent["animation"] += 1
                sent["names"].append(getattr(buf, "name", ""))
                buf.seek(0)
                data = buf.read()
                self.assertTrue(data.startswith(b"GIF"))
                return True
            def send_document(self, *a, **k):
                sent["document"] += 1
            def send_photo(self, *a, **k):
                sent["photo"] += 1

        # bind assertion
        Dummy.assertTrue = self.assertTrue
        import awgctl, fixtures as fx
        orig_bot, orig_read = botmod.bot, awgctl.read_file
        awgctl.read_file = fx.fake_read_file()
        botmod.bot = Dummy()
        try:
            link = awgctl.build_vpn_link(
                awgctl.TUNNELS["awg2"], fixtures.CLIENT_PRIV, fixtures.CLIENT_PUB,
                "10.8.1.77", fixtures.SRV_PUB_KEY, fixtures.SRV_PSK_KEY, "Dummy")
            botmod.send_vpn_qr(1, link, "dummy-vpn", "caption")
        finally:
            botmod.bot = orig_bot
            awgctl.read_file = orig_read
        self.assertEqual(sent["animation"], 1)
        self.assertTrue(sent["names"][0].endswith(".gif"))
        self.assertEqual(sent["photo"], 0)
