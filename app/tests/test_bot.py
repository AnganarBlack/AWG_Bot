# -*- coding: utf-8 -*-
"""Юнит-тесты слоя бота: имена файлов, наборы форматов, оформление, выдача.

Telegram не дёргается ни разу: токен подставляется фальшивый, отправка файлов
подменяется. Импорт bot.py сам по себе в сеть не ходит.
"""
import json
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

os.environ["AWGBOT_TOKEN"] = "0:фальшивый-токен-для-тестов"

import awgctl
import fixtures
from awgctl import AwgError
from test_awgctl import load_decode_vpn

try:
    import bot as botmod
except ImportError as e:                     # telebot ставится в venv бота
    raise unittest.SkipTest("bot.py не импортируется: %s" % e)


class TestSafeFilename(unittest.TestCase):
    """Имя приходит от человека и попадает в имя файла — почистить обязательно."""

    def test_keeps_readable_names(self):
        self.assertEqual(botmod.safe_filename("Ната телефон"), "Ната-телефон")
        self.assertEqual(botmod.safe_filename("iphone_15"), "iphone_15")
        self.assertEqual(botmod.safe_filename("ноут-2"), "ноут-2")

    def test_no_path_traversal(self):
        out = botmod.safe_filename("../../etc/passwd")
        self.assertEqual(out, "etc-passwd")
        for bad in ("/", "\\", "..", ":"):
            self.assertNotIn(bad, botmod.safe_filename("a/b\\c..d:e"))

    def test_no_leading_or_trailing_dashes(self):
        self.assertEqual(botmod.safe_filename("  Ната  "), "Ната")
        self.assertFalse(botmod.safe_filename("!!!имя!!!").startswith("-"))

    def test_empty_falls_back(self):
        self.assertEqual(botmod.safe_filename(""), "client")
        self.assertEqual(botmod.safe_filename("///"), "client")

    def test_length_capped(self):
        self.assertLessEqual(len(botmod.safe_filename("я" * 200)), 40)


class TestFormats(unittest.TestCase):
    """Выбор формата при создании: что именно уедет человеку."""

    def test_keys(self):
        self.assertEqual(set(botmod.FORMATS), {"vpn", "wg", "both"})

    def test_vpn_is_amnezia_file_and_its_qr(self):
        self.assertEqual(botmod.FORMATS["vpn"], ("vpn", "qrvpn"))

    def test_wg_is_conf_and_qr(self):
        self.assertEqual(set(botmod.FORMATS["wg"]), {"conf", "qr"})

    def test_both_is_union(self):
        self.assertEqual(set(botmod.FORMATS["both"]),
                         set(botmod.FORMATS["vpn"]) | set(botmod.FORMATS["wg"]))

    def test_kinds_known(self):
        for kinds in botmod.FORMATS.values():
            self.assertTrue(set(kinds) <= {"conf", "vpn", "qr", "qrvpn"})


class TestSendConfigs(unittest.TestCase):
    """Регрессия на «Внутренний сбой: pub» — записи без поля pub ломали выдачу."""

    def setUp(self):
        self.docs, self.photos, self.anims = [], [], []
        self._orig = (awgctl.read_file, botmod.bot.send_document,
                      botmod.bot.send_photo, getattr(botmod.bot, "send_animation", None))
        awgctl.read_file = fixtures.fake_read_file()
        botmod.bot.send_document = lambda chat, f, **kw: self.docs.append((f.name, f.getvalue()))
        botmod.bot.send_photo = lambda chat, f, **kw: self.photos.append(f.name)
        botmod.bot.send_animation = lambda chat, f, **kw: self.anims.append((f.name, f.getvalue()))
        self.addCleanup(self.restore)

    def restore(self):
        awgctl.read_file, botmod.bot.send_document, botmod.bot.send_photo, anim = self._orig
        if anim is not None:
            botmod.bot.send_animation = anim

    def rec(self, **kw):
        r = {"name": "Ната телефон", "ip": "10.8.1.77", "tunnel": "awg2",
             "pub": fixtures.CLIENT_PUB, "priv": fixtures.CLIENT_PRIV,
             "psk": fixtures.SRV_PSK_KEY, "server_pub": fixtures.SRV_PUB_KEY,
             "created": time.time()}
        r.update(kw)
        return r

    def test_conf_file(self):
        botmod.send_configs(1, "awg2", self.rec(), kinds=("conf",))
        name, data = self.docs[0]
        self.assertEqual(name, "Ната-телефон-49778.conf")
        self.assertIn(b"Address = 10.8.1.77/32", data)

    def test_vpn_file(self):
        botmod.send_configs(1, "awg2", self.rec(), kinds=("vpn",))
        name, data = self.docs[0]
        self.assertEqual(name, "Ната-телефон-49778.vpn")
        obj = load_decode_vpn().decode(data.decode("utf-8"))
        proto = obj["containers"][0]["awg"]
        self.assertEqual(json.loads(proto["last_config"])["clientId"], fixtures.CLIENT_PUB)

    def test_qr_photo(self):
        botmod.send_configs(1, "awg2", self.rec(), kinds=("qr",))
        self.assertEqual(self.photos, ["Ната-телефон.png"])

    def test_qrvpn_photo_has_its_own_name(self):
        """Два QR в одном диалоге не должны приходить под одинаковым именем."""
        botmod.send_configs(1, "awg2", self.rec(), kinds=("qr", "qrvpn"))
        self.assertEqual(self.photos, ["Ната-телефон.png"])
        self.assertEqual(self.anims[0][0], "Ната-телефон-vpn.gif")
        self.assertTrue(self.anims[0][1].startswith(b"GIF"))

    def test_qrvpn_encodes_the_link_not_the_conf(self):
        payloads = []
        orig, botmod.send_vpn_qr = botmod.send_vpn_qr, lambda chat, p, f, c: payloads.append(p)
        try:
            botmod.send_configs(1, "awg2", self.rec(), kinds=("qrvpn",))
        finally:
            botmod.send_vpn_qr = orig
        self.assertEqual(len(payloads), 1)
        self.assertTrue(payloads[0].startswith("vpn://"))
        self.assertEqual(payloads[0], botmod.client_link("awg2", self.rec()))

    def test_link_fits_a_single_qr(self):
        """Раньше считалось, что ссылка в код не влезает. Влезает — и с запасом:
        версия 40 последняя, дальше приложению понадобилась бы серия кодов."""
        import qrcode
        for tkey in ("awg2", "awg3"):
            qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_L)
            qr.add_data(botmod.client_link(tkey, self.rec(tunnel=tkey)))
            qr.make(fit=True)
            self.assertLessEqual(qr.version, 30, "%s: код версии %d" % (tkey, qr.version))

    def test_all_three(self):
        botmod.send_configs(1, "awg2", self.rec(), kinds=("conf", "vpn", "qr"))
        self.assertEqual([n for n, _ in self.docs],
                         ["Ната-телефон-49778.conf", "Ната-телефон-49778.vpn"])
        self.assertEqual(len(self.photos), 1)

    def test_record_without_pub_does_not_crash(self):
        """Старые записи state.json без поля pub — .vpn всё равно должен уйти."""
        rec = self.rec()
        rec.pop("pub")
        botmod.send_configs(1, "awg2", rec, kinds=("conf", "vpn", "qr"))
        self.assertEqual(len(self.docs), 2)

    def test_third_tunnel_tag(self):
        """Порт в имени файла берётся из самого туннеля: awg3 тоже обфусцированный,
        и по одному признаку obfuscated его файлы получали бы чужой порт 49778."""
        botmod.send_configs(1, "awg3", self.rec(tunnel="awg3"), kinds=("conf",))
        self.assertEqual(self.docs[0][0], "Ната-телефон-49900.conf")


def a_record(**kw):
    r = {"name": "Ната телефон", "ip": "10.8.1.77", "tunnel": "awg2",
         "pub": fixtures.CLIENT_PUB, "priv": fixtures.CLIENT_PRIV,
         "psk": fixtures.SRV_PSK_KEY, "server_pub": fixtures.SRV_PUB_KEY,
         "created": time.time()}
    r.update(kw)
    return r


class TestTextDelivery(unittest.TestCase):
    """Выдача текстом: .conf блоком <pre>, для .vpn — строка vpn://.

    Файл годится не всегда: чужой телефон, рабочий компьютер, пересылка в другой
    мессенджер. Плюс предел Telegram в 4096 символов — обрезанная ссылка молча
    не импортируется, поэтому длинное должно уходить файлом.
    """

    def setUp(self):
        self.msgs, self.docs = [], []
        self._orig = (awgctl.read_file, botmod.bot.send_message,
                      botmod.bot.send_document, botmod.TG_LIMIT)
        awgctl.read_file = fixtures.fake_read_file()
        botmod.bot.send_message = lambda chat, text, **kw: self.msgs.append(text)
        botmod.bot.send_document = lambda chat, f, **kw: self.docs.append(
            (f.name, f.getvalue(), kw.get("caption", "")))
        self.addCleanup(self.restore)

    def restore(self):
        (awgctl.read_file, botmod.bot.send_message,
         botmod.bot.send_document, botmod.TG_LIMIT) = self._orig

    def test_conf_text_is_whole_config_in_pre(self):
        botmod.send_configs(1, "awg2", a_record(), kinds=("ctext",))
        self.assertEqual(len(self.msgs), 2)
        txt = self.msgs[1]
        self.assertIn("<pre>", txt)
        self.assertIn("</pre>", txt)
        for line in ("[Interface]", "Address = 10.8.1.77/32", "[Peer]",
                     "PrivateKey = " + fixtures.CLIENT_PRIV,
                     "Endpoint = 203.0.113.55:49778"):
            self.assertIn(line, txt)
        self.assertEqual(self.docs, [])

    def test_conf_text_carries_obfuscation(self):
        """Без H1..H4 дословно клиент 49778 не поднимется — они обязаны быть в тексте."""
        botmod.send_configs(1, "awg2", a_record(), kinds=("ctext",))
        self.assertIn("H1 = 1951503578-2108307535", self.msgs[1])

    def test_payload_goes_in_its_own_message(self):
        """Ради этого и разделяли: «копировать» на сообщении должно давать ровно
        конфиг или ровно ссылку, без пояснения сверху."""
        for kinds, marker in ((("ctext",), "[Interface]"), (("vtext",), "vpn://")):
            self.msgs.clear()
            botmod.send_configs(1, "awg2", a_record(), kinds=kinds)
            self.assertEqual(len(self.msgs), 2)
            self.assertNotIn(marker, self.msgs[0])          # пояснение — без полезной части
            self.assertTrue(self.msgs[1].startswith("<"))   # второе сообщение — только блок
            body = self.msgs[1]
            self.assertIn(marker, body)
            for word in ("Следующим сообщением", "приложении", "туннель →"):
                self.assertNotIn(word, body)

    def test_conf_text_html_escaped(self):
        """I1 содержит `<r 2><b 0x…>` — незаэкранированный, он сломает разбор HTML."""
        botmod.send_configs(1, "awg2", a_record(), kinds=("ctext",))
        self.assertIn("&lt;r 2&gt;", self.msgs[1])
        self.assertNotIn("<r 2>", self.msgs[1])

    def test_conf_text_on_second_tunnel(self):
        botmod.send_configs(1, "awg3", a_record(tunnel="awg3"), kinds=("ctext",))
        self.assertIn("Endpoint = 203.0.113.55:49900", self.msgs[1])
        self.assertIn("RandomTrailers = on", self.msgs[1])

    def test_vpn_text_is_link(self):
        botmod.send_configs(1, "awg2", a_record(), kinds=("vtext",))
        txt = self.msgs[1]
        self.assertIn("vpn://", txt)
        link = txt[txt.index("vpn://"):].split("<")[0]
        obj = load_decode_vpn().decode(link)
        proto = obj["containers"][0]["awg"]
        self.assertEqual(json.loads(proto["last_config"])["client_ip"], "10.8.1.77")

    def test_both_texts_fit_the_telegram_limit(self):
        """Ради этого предела и городился запасной путь — проверяем на живых длинах."""
        for tkey in ("awg2", "awg3"):
            self.msgs.clear()
            botmod.send_configs(1, tkey, a_record(tunnel=tkey), kinds=("ctext", "vtext"))
            self.assertEqual(len(self.msgs), 4, tkey)      # два пояснения и два блока
            for txt in self.msgs:
                self.assertLessEqual(len(txt), botmod.TG_LIMIT, tkey)

    def test_too_long_link_goes_as_file(self):
        botmod.TG_LIMIT = 200
        botmod.send_configs(1, "awg2", a_record(), kinds=("vtext",))
        self.assertEqual(self.msgs, [])
        name, data, caption = self.docs[0]
        self.assertEqual(name, "Ната-телефон-49778.vpn")
        self.assertTrue(data.startswith(b"vpn://"))
        self.assertIn("не влезла", caption)
        self.assertIn("200", caption)

    def test_too_long_conf_goes_as_file(self):
        botmod.TG_LIMIT = 100
        botmod.send_configs(1, "awg2", a_record(), kinds=("ctext",))
        self.assertEqual(self.msgs, [])
        name, data, caption = self.docs[0]
        self.assertEqual(name, "Ната-телефон-49778.conf")
        self.assertIn(b"Address = 10.8.1.77/32", data)
        self.assertIn("файлом", caption)

    def test_exactly_at_the_limit_still_goes_as_text(self):
        """Предел считается по сообщению с полезной частью, вместе с тегами вокруг."""
        fits = "x" * (botmod.TG_LIMIT - len("<code></code>"))
        botmod.send_text_or_file(1, "пояснение", fits, "code", "a.vpn", "note")
        self.assertEqual(len(self.msgs), 2)
        self.assertEqual(len(self.msgs[1]), botmod.TG_LIMIT)
        self.assertEqual(self.docs, [])
        self.msgs.clear()
        botmod.send_text_or_file(1, "пояснение", fits + "x", "code", "a.vpn", "note")
        self.assertEqual(self.msgs, [])
        self.assertEqual(len(self.docs), 1)


class TestGiveKeyboard(unittest.TestCase):
    """Кнопки под «✅ Создан …»: набор зависит от выбранного формата."""

    def rows(self, fmt, tkey="awg2"):
        kb = botmod.give_keyboard(tkey, "ABCDEFGH12345678", fmt)
        return [[(b.text, b.callback_data) for b in row] for row in kb.keyboard]

    def flat(self, fmt, tkey="awg2"):
        return [b for row in self.rows(fmt, tkey) for b in row]

    def test_wg_has_file_qr_and_text(self):
        kinds = [cb.split(":")[1] for _, cb in self.flat("wg") if cb.startswith("give:")]
        self.assertEqual(kinds, ["conf", "qr", "ctext"])

    def test_vpn_has_its_own_qr(self):
        """Ссылка vpn:// в QR влезает (версия 26) и приложение коды сканирует —
        когда-то считалось иначе, и кнопки QR у этого формата не было."""
        kinds = [cb.split(":")[1] for _, cb in self.flat("vpn") if cb.startswith("give:")]
        self.assertEqual(kinds, ["vpn", "qrvpn", "vtext"])

    def test_both_offers_every_kind(self):
        kinds = [cb.split(":")[1] for _, cb in self.flat("both") if cb.startswith("give:")]
        self.assertEqual(set(kinds), {"conf", "qr", "ctext", "vpn", "qrvpn", "vtext"})

    def test_labels_unambiguous_when_two_formats(self):
        """Две кнопки «Текстом в чат» в одной клавиатуре человек не различит."""
        labels = [t for t, _ in self.flat("both")]
        self.assertEqual(len(labels), len(set(labels)))

    def test_home_button_present(self):
        self.assertTrue(any("меню" in t for t, _ in self.flat("wg")))

    def test_callback_data_valid(self):
        for fmt in ("vpn", "wg", "both"):
            for _, cb in self.flat(fmt, "awg3"):
                self.assertLessEqual(len(cb.encode("utf-8")), 64)   # предел Telegram
                if cb.startswith("give:"):
                    kind, tkey, short = cb.split(":")[1:]
                    self.assertIn(kind, botmod.KINDS)
                    self.assertEqual(tkey, "awg3")
                    self.assertEqual(short, "ABCDEFGH12345678")


class TestGiveRoute(unittest.TestCase):
    """Нажатие кнопки выдачи: любое, сколько угодно раз, в том числе текстом."""

    def setUp(self):
        self.msgs, self.docs, self.photos, self.answers = [], [], [], []
        self.clients = [{"pub": fixtures.CLIENT_PUB, "name": "Ната телефон",
                         "ip": "10.8.1.77", "idle": 60}]
        self._orig = (awgctl.read_file, awgctl.list_clients, botmod.bot.send_message,
                      botmod.bot.send_document, botmod.bot.send_photo,
                      botmod.bot.answer_callback_query, botmod.STATE["clients"])
        awgctl.read_file = fixtures.fake_read_file()
        awgctl.list_clients = lambda tkey: self.clients
        botmod.bot.send_message = lambda chat, text, **kw: self.msgs.append(text)
        botmod.bot.send_document = lambda chat, f, **kw: self.docs.append(f.name)
        botmod.bot.send_photo = lambda chat, f, **kw: self.photos.append(f.name)
        botmod.bot.answer_callback_query = lambda cid, text=None, **kw: self.answers.append(text)
        botmod.STATE["clients"] = {fixtures.CLIENT_PUB: a_record()}
        self.addCleanup(self.restore)

    def restore(self):
        (awgctl.read_file, awgctl.list_clients, botmod.bot.send_message,
         botmod.bot.send_document, botmod.bot.send_photo,
         botmod.bot.answer_callback_query, botmod.STATE["clients"]) = self._orig

    def route(self, data, uid=111):
        botmod.route(FakeCall(uid, data), 42, 7, data)

    def short(self):
        return fixtures.CLIENT_PUB[:16]

    def test_text_button_sends_message(self):
        self.route("give:ctext:awg2:%s" % self.short())
        self.assertEqual(len(self.msgs), 2)
        self.assertIn("<pre>", self.msgs[1])

    def test_link_button_sends_message(self):
        self.route("give:vtext:awg2:%s" % self.short())
        self.assertIn("vpn://", self.msgs[1])

    def test_pressing_twice_sends_twice(self):
        """Владелец просил: жать можно любые кнопки и по несколько раз."""
        self.route("give:ctext:awg2:%s" % self.short())
        self.route("give:ctext:awg2:%s" % self.short())
        self.route("give:conf:awg2:%s" % self.short())
        self.assertEqual(len(self.msgs), 4)      # два нажатия по два сообщения
        self.assertEqual(self.docs, ["Ната-телефон-49778.conf"])

    def test_unknown_kind_sends_nothing(self):
        self.route("give:whatever:awg2:%s" % self.short())
        self.assertEqual((self.msgs, self.docs, self.photos), ([], [], []))

    def test_foreign_peer_has_no_key(self):
        """У чужого конфига приватного ключа нет — текстом его тоже не собрать."""
        botmod.STATE["clients"] = {}
        self.route("give:ctext:awg2:%s" % self.short())
        self.assertEqual(self.msgs, [])
        self.assertIn("Ключа нет", self.answers[-1])


class TestCreatedScreen(unittest.TestCase):
    """После создания кнопки выдачи должны быть сразу под сообщением."""

    def setUp(self):
        self.edits, self.kbs, self.sent = [], [], []
        self._orig = (awgctl.add_client, botmod.safe_edit, botmod.send_configs,
                      botmod.notify_admins, botmod.save_state,
                      botmod.bot.answer_callback_query, botmod.STATE["clients"])
        awgctl.add_client = lambda tkey, name: {
            "pub": fixtures.CLIENT_PUB, "priv": fixtures.CLIENT_PRIV,
            "psk": fixtures.SRV_PSK_KEY, "server_pub": fixtures.SRV_PUB_KEY,
            "ip": "10.8.1.77", "created": time.time()}
        botmod.safe_edit = self.fake_edit
        botmod.send_configs = lambda chat, tkey, rec, kinds: self.sent.append(tuple(kinds))
        botmod.notify_admins = lambda text, except_uid=None: None
        botmod.save_state = lambda: None
        botmod.bot.answer_callback_query = lambda *a, **kw: None
        botmod.STATE["clients"] = {}
        botmod.DRAFTS.clear()
        self.addCleanup(self.restore)

    def restore(self):
        (awgctl.add_client, botmod.safe_edit, botmod.send_configs, botmod.notify_admins,
         botmod.save_state, botmod.bot.answer_callback_query,
         botmod.STATE["clients"]) = self._orig
        botmod.DRAFTS.clear()

    def fake_edit(self, chat, mid, text, kb):
        self.edits.append(text)
        self.kbs.append([(b.text, b.callback_data) for row in kb.keyboard for b in row])

    def create(self, fmt, tkey="awg3"):
        botmod.DRAFTS[111] = {"tunnel": tkey, "name": "Ната телефон", "ip": "10.8.1.77"}
        data = "mkgo:%s:%s" % (tkey, fmt)
        botmod.route(FakeCall(111, data), 42, 7, data)

    def test_files_still_go_by_chosen_format(self):
        self.create("wg")
        self.assertEqual(self.sent, [botmod.FORMATS["wg"]])

    def test_buttons_under_created_message(self):
        self.create("wg")
        self.assertIn("✅ <b>Создан", self.edits[-1])
        labels = [t for t, _ in self.kbs[-1]]
        self.assertTrue(any("Файл" in t for t in labels))
        self.assertTrue(any("QR" in t for t in labels))
        self.assertTrue(any("Текстом в чат" in t for t in labels))

    def test_buttons_point_at_the_new_peer(self):
        self.create("wg")
        for _, cb in self.kbs[-1]:
            if cb.startswith("give:"):
                self.assertTrue(cb.endswith(":awg3:%s" % fixtures.CLIENT_PUB[:16]))

    def test_vpn_format_offers_qr_of_the_link(self):
        self.create("vpn", "awg3")
        self.assertTrue(any("QR" in t for t, _ in self.kbs[-1]))
        self.assertTrue(any("Текстом в чат" in t for t, _ in self.kbs[-1]))

    def test_lost_draft_still_says_so(self):
        data = "mkgo:awg2:wg"
        botmod.route(FakeCall(111, data), 42, 7, data)
        self.assertIn("Заготовка потерялась", self.edits[-1])
        self.assertEqual(self.sent, [])


class TestStateMigration(unittest.TestCase):
    """У каждой записи в state.json должно быть поле pub — иначе выдача падала."""

    def test_live_state_migrated(self):
        clients = botmod.STATE.get("clients", {})
        if not clients:
            self.skipTest("в state.json пока нет выданных ботом конфигов")
        for pub, rec in clients.items():
            self.assertEqual(rec.get("pub"), pub)


class TestFormatting(unittest.TestCase):

    def test_human_bytes(self):
        self.assertEqual(botmod.human_bytes(0), "0 Б")
        self.assertEqual(botmod.human_bytes(1023), "1023 Б")
        self.assertEqual(botmod.human_bytes(1024), "1 КБ")
        self.assertEqual(botmod.human_bytes(5 * 1024 ** 3), "5 ГБ")

    def test_human_idle(self):
        self.assertEqual(botmod.human_idle(None), "никогда")
        self.assertEqual(botmod.human_idle(10), "только что")
        self.assertEqual(botmod.human_idle(600), "10 мин назад")
        self.assertEqual(botmod.human_idle(7200), "2 ч назад")
        self.assertEqual(botmod.human_idle(3 * 86400), "3 дн назад")

    def test_dot(self):
        self.assertEqual(botmod.dot({"idle": None}), "⚪")
        self.assertEqual(botmod.dot({"idle": 60}), "🟢")
        self.assertEqual(botmod.dot({"idle": 60}), "🟢")
        self.assertEqual(botmod.dot({"idle": 6 * 3600}), "🟡")
        self.assertEqual(botmod.dot({"idle": 5 * 86400}), "🟡")
        self.assertEqual(botmod.dot({"idle": 200 * 86400}), "⚪")

    def test_esc(self):
        self.assertEqual(botmod.esc("<b>&"), "&lt;b&gt;&amp;")


class TestFindPeer(unittest.TestCase):
    """В callback_data лезет только 16 символов ключа — по ним и ищем."""

    def setUp(self):
        self.clients = [
            {"pub": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA1=", "name": "Ната", "ip": "10.8.1.2"},
            {"pub": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB2=", "name": "Андрей", "ip": "10.8.1.3"},
        ]
        self._orig = awgctl.list_clients
        awgctl.list_clients = lambda tkey: self.clients
        self.addCleanup(lambda: setattr(awgctl, "list_clients", self._orig))

    def test_found_by_prefix(self):
        c = botmod.find_peer("awg2", self.clients[1]["pub"][:16])
        self.assertEqual(c["name"], "Андрей")

    def test_missing_returns_none(self):
        self.assertIsNone(botmod.find_peer("awg2", "ZZZZZZZZZZZZZZZZ"))


# --------------------------------------------------------------------------
# экран чистки молчащих конфигов
# --------------------------------------------------------------------------

DAY = 86400


def sc(pub, name="кто-то", ip="10.8.1.5", idle=None):
    return {"pub": pub, "name": name, "ip": ip, "idle": idle, "tunnel": "awg2"}


class TestTunnelSwitchButtons(unittest.TestCase):
    """С экрана любого туннеля видны все остальные.

    Регрессия: и в списке конфигов, и на экране чистки «другой туннель» считался
    как awg1↔awg2, поэтому третий туннель в меню просто не показывался. Туннелей
    снова два (49849 убран), но список строится по TUNNELS, а не парой.
    """

    def setUp(self):
        self.buttons = []
        self._orig = (awgctl.list_clients, botmod.safe_edit)
        awgctl.list_clients = lambda tkey: []
        botmod.safe_edit = self.fake_edit
        self.addCleanup(self.restore)

    def restore(self):
        awgctl.list_clients, botmod.safe_edit = self._orig

    def fake_edit(self, chat, mid, text, kb):
        self.buttons = [(b.text, b.callback_data) for row in kb.keyboard for b in row]

    def switches(self):
        return [cb for t, cb in self.buttons if t.startswith("🔀")]

    def test_list_screen_has_no_server_switch_and_goes_back_to_server(self):
        """Серверы выбираются один раз, в «Все конфиги»; внутри списка переключателей нет."""
        botmod.render_list(42, 7, "all", "awg2", 0)
        self.assertEqual(self.switches(), [])
        self.assertIn("cs:awg2", [cb for _, cb in self.buttons])

    def test_list_screen_keeps_mode(self):
        botmod.render_list(42, 7, "live", "awg3", 0)
        self.assertEqual(self.switches(), [])
        self.assertIn(("📋 Все", "list:all:awg3:0"), self.buttons)

    def test_stale_screen_has_no_server_switch(self):
        botmod.render_stale(42, 7, 111, "awg2", 0, cands=[])
        self.assertEqual(self.switches(), [])
        self.assertIn("cs:awg2", [cb for _, cb in self.buttons])


class TestLiveList(unittest.TestCase):
    """«Активные» — это кто в сети сейчас, а не кто заходил за сутки.

    Регрессия: порог был 86400, и в список попадал любой, у кого рукопожатие
    было утром. Хозяин ждёт от кнопки «кто подключён прямо сейчас».
    """

    def setUp(self):
        self.text = ""
        self.buttons = []
        self._orig = (awgctl.list_clients, botmod.safe_edit)
        botmod.safe_edit = self.fake_edit
        self.addCleanup(self.restore)

    def restore(self):
        awgctl.list_clients, botmod.safe_edit = self._orig

    def fake_edit(self, chat, mid, text, kb):
        self.text = text
        self.buttons = [(b.text, b.callback_data) for row in kb.keyboard for b in row]

    def names(self):
        return [t.split(" ", 1)[1].split(" \u00b7 ")[0] for t, cb in self.buttons
                if cb.startswith("peer:")]

    def feed(self, clients):
        awgctl.list_clients = lambda tkey: clients

    def peer(self, name, idle, ip="10.8.1.5"):
        return {"tunnel": "awg2", "pub": name + "=" * 16, "ip": ip, "name": name,
                "named": True, "handshake": 0, "idle": idle, "rx": 0, "tx": 0,
                "in_runtime": True, "in_table": True, "disabled": False}

    def test_threshold_is_ten_minutes(self):
        self.assertEqual(botmod.ONLINE_AFTER, 600)

    def test_only_those_online_now(self):
        self.feed([self.peer("Онлайн", 60), self.peer("Почти", 599),
                   self.peer("Утром", 6 * 3600), self.peer("Вчера", 25 * 3600),
                   self.peer("Никогда", None)])
        botmod.render_list(42, 7, "live", "awg2", 0)
        self.assertEqual(sorted(self.names()), ["Онлайн", "Почти"])
        self.assertIn("2</b> из 5", self.text)
        self.assertIn("10 минут", self.text)

    def test_migration_filters_are_gone(self):
        """Фильтров «NewIP / не перешли» нет; старые кнопки показывают просто все конфиги."""
        self.feed([self.peer("После", 60), self.peer("До", 99999999)])
        for old in ("new", "old"):
            botmod.render_list(42, 7, old, "awg3", 0)
            self.assertEqual(sorted(self.names()), ["До", "После"])
            labels = " ".join(t for t, _ in self.buttons)
            self.assertNotIn("NewIP", labels)
            self.assertNotIn("Не перешли", labels)

    def test_all_mode_keeps_everyone(self):
        self.feed([self.peer("Онлайн", 60), self.peer("Утром", 6 * 3600)])
        botmod.render_list(42, 7, "all", "awg2", 0)
        self.assertEqual(sorted(self.names()), ["Онлайн", "Утром"])


class TestStaleChecks(unittest.TestCase):
    """Галочки: по умолчанию отмечены все, тык снимает и возвращает."""

    def setUp(self):
        botmod.STALE.clear()
        self.addCleanup(botmod.STALE.clear)
        self.cands = [sc("A=", "Ната"), sc("B=", "Петя"), sc("C=", "Ёлка")]

    def pick(self, tkey="awg2"):
        return [c["pub"] for c in botmod.stale_pick(111, tkey, self.cands)]

    def test_all_checked_by_default(self):
        self.assertEqual(self.pick(), ["A=", "B=", "C="])

    def test_toggle_off_and_back(self):
        botmod.stale_toggle(111, "awg2", "B=")
        self.assertEqual(self.pick(), ["A=", "C="])
        botmod.stale_toggle(111, "awg2", "B=")
        self.assertEqual(self.pick(), ["A=", "B=", "C="])

    def test_new_candidate_arrives_checked(self):
        """Отмеченное не храним — иначе появившийся кандидат оказался бы снятым."""
        botmod.stale_toggle(111, "awg2", "A=")
        self.cands.append(sc("D=", "Новый"))
        self.assertEqual(self.pick(), ["B=", "C=", "D="])

    def test_uncheck_all_then_nothing_deleted(self):
        off = botmod.stale_off(111, "awg2")
        off.update(c["pub"] for c in self.cands)
        self.assertEqual(self.pick(), [])

    def test_switching_tunnel_starts_over(self):
        botmod.stale_toggle(111, "awg2", "A=")
        self.assertEqual(self.pick("awg3"), ["A=", "B=", "C="])

    def test_users_do_not_share_selection(self):
        botmod.stale_toggle(111, "awg2", "A=")
        self.assertEqual([c["pub"] for c in botmod.stale_pick(222, "awg2", self.cands)],
                         ["A=", "B=", "C="])

    def test_cleanup_button_is_per_server_not_in_main_menu(self):
        labels = [b.text for row in botmod.main_menu(111).keyboard for b in row]
        self.assertFalse(any("2 недели" in t for t in labels))
        seen = []
        orig = botmod.safe_edit
        botmod.safe_edit = lambda chat, mid, text, kb: seen.extend(
            (b.text, b.callback_data) for row in kb.keyboard for b in row)
        try:
            botmod.render_server_hub(1, 2, "awg2")
        finally:
            botmod.safe_edit = orig
        self.assertIn(("🧹 Не подключались 2 недели", "stale:awg2:0"), seen)


class TestStaleNote(unittest.TestCase):
    """Строка кандидата: свежий конфиг без рукопожатия должно быть видно глазами."""

    def test_never_connected_marked(self):
        note = botmod.stale_note(sc("A=", idle=None), None)
        self.assertIn("не выходил ни разу", note)

    def test_fresh_bot_config_shows_creation_age(self):
        rec = {"created": time.time() - 2 * DAY}
        note = botmod.stale_note(sc("A=", idle=None), rec)
        self.assertIn("не выходил ни разу", note)
        self.assertIn("создан ботом 2 дн назад", note)

    def test_foreign_config_marked(self):
        note = botmod.stale_note(sc("A=", idle=30 * DAY), None)
        self.assertIn("создан <b>не ботом</b>", note)

    def test_idle_shown_for_silent(self):
        self.assertIn("20 дн назад", botmod.stale_note(sc("A=", idle=20 * DAY), None))


class TestNameLines(unittest.TestCase):

    def test_name_and_ip(self):
        self.assertEqual(botmod.name_lines([sc("A=", "Ната", "10.8.1.2")]),
                         "• Ната · <code>10.8.1.2</code>")

    def test_html_escaped(self):
        self.assertIn("&lt;b&gt;", botmod.name_lines([sc("A=", "<b>")]))

    def test_long_list_capped(self):
        out = botmod.name_lines([sc("%d=" % i, "имя%d" % i) for i in range(40)], limit=30)
        self.assertEqual(len(out.split("\n")), 31)
        self.assertIn("…и ещё 10", out)

    def test_empty(self):
        self.assertEqual(botmod.name_lines([]), "— пусто")


class FakeCall:
    """Минимальный callback_query: route() трогает только эти поля."""

    def __init__(self, uid, data):
        self.id = "cb"
        self.data = data
        self.from_user = type("U", (), {"id": uid, "username": "tester", "first_name": "Т"})()
        self.message = type("M", (), {"chat": type("C", (), {"id": 42})(), "message_id": 7})()


class TestStaleDeleteFlow(unittest.TestCase):
    """Кнопка «Удалить отмеченные»: пачка уходит в delete_many, отчёт — X из Y."""

    def setUp(self):
        self.clients = [sc("A=", "Ната", "10.8.1.2", idle=None),
                        sc("B=", "Петя", "10.8.1.3", idle=20 * DAY),
                        sc("C=", "Живой", "10.8.1.4", idle=600)]
        self.edits, self.kbs, self.buttons, self.notes, self.calls = [], [], [], [], []
        self.result = {"tunnel": "awg2", "deleted": ["A=", "B="], "failed": "", "error": "",
                       "total": 2, "backup": "/opt/awgbot/backups/20260807-120000_before-cleanup"}

        self._orig = (awgctl.list_clients, awgctl.delete_many, botmod.safe_edit,
                      botmod.notify_admins, botmod.save_state,
                      botmod.bot.answer_callback_query, botmod.STATE["clients"])
        awgctl.list_clients = lambda tkey: self.clients
        awgctl.delete_many = self.fake_delete_many
        botmod.safe_edit = self.fake_edit
        botmod.notify_admins = lambda text, except_uid=None: self.notes.append(text)
        botmod.save_state = lambda: None
        botmod.bot.answer_callback_query = lambda *a, **kw: None
        # живой state.json трогать нельзя — подменяем словарь целиком.
        # created — месячной давности: конфиги моложе двух недель в кандидаты
        # на чистку не попадают, и поток удаления на них просто не проверить
        botmod.STATE["clients"] = {"A=": {"pub": "A=", "name": "Ната",
                                          "created": time.time() - 30 * DAY}}
        botmod.STALE.clear()
        self.addCleanup(self.restore)

    def restore(self):
        (awgctl.list_clients, awgctl.delete_many, botmod.safe_edit, botmod.notify_admins,
         botmod.save_state, botmod.bot.answer_callback_query,
         botmod.STATE["clients"]) = self._orig
        botmod.STALE.clear()

    def fake_edit(self, chat, mid, text, kb):
        self.edits.append(text)
        self.buttons.append([(b.text, b.callback_data) for row in kb.keyboard for b in row])
        self.kbs.append([b.text for row in kb.keyboard for b in row])

    def press(self, label):
        """Нажать кнопку ровно так, как это делает Telegram: её же callback_data.
        Регрессия: у «Снять все» код был перепутан с «Отметить все», и проверка
        обработчика напрямую этого не ловила — кнопка молчала, а тест был зелёный."""
        data = next(cb for t, cb in self.buttons[-1] if label in t)
        self.route(data)

    def fake_delete_many(self, tkey, pubkeys):
        self.calls.append((tkey, list(pubkeys)))
        return self.result

    def route(self, data, uid=111):
        botmod.route(FakeCall(uid, data), 42, 7, data)

    def test_only_stale_offered(self):
        """Активный конфиг в кандидаты не попадает, даже если он рядом в списке."""
        self.route("stale:awg2:0")
        self.assertIn("Ната", self.edits[-1])
        self.assertNotIn("Живой", self.edits[-1])

    def test_freshly_issued_config_is_not_offered(self):
        """Выданный вчера конфиг ещё «не выходил на связь ни разу», но предлагать
        его к удалению рано — свои две недели он не отжил."""
        botmod.STATE["clients"]["A="]["created"] = time.time() - DAY
        self.route("stale:awg2:0")
        self.assertNotIn("Ната", self.edits[-1])

    def test_deletes_checked_only(self):
        self.result = dict(self.result, deleted=["A="], total=1)
        self.route("stale:awg2:0")
        self.press("Петя")                   # снять галочку с Пети
        self.route("stgo:awg2")
        self.assertEqual(self.calls, [("awg2", ["A="])])
        self.assertIn("Удалено 1 из 1", self.edits[-1])

    def test_whole_chain_through_buttons(self):
        """От списка до удаления — только нажатиями, без рукописных callback_data."""
        self.route("stale:awg2:0")
        self.press("Удалить отмеченные")
        self.press("Да, удалить")
        self.assertEqual(self.calls, [("awg2", ["A=", "B="])])

    def test_checkbox_glyph_follows_toggle(self):
        self.route("stale:awg2:0")
        self.assertTrue(any(b.startswith("☑ Ната") for b in self.kbs[-1]))
        self.press("Ната")
        self.assertTrue(any(b.startswith("☐ Ната") for b in self.kbs[-1]))

    def test_delete_button_counts_checked(self):
        self.route("stale:awg2:0")
        self.assertTrue(any("Удалить отмеченные (2)" in b for b in self.kbs[-1]))
        self.press("Ната")
        self.assertTrue(any("Удалить отмеченные (1)" in b for b in self.kbs[-1]))

    def test_uncheck_all_button(self):
        self.route("stale:awg2:0")
        self.press("Снять все")
        self.assertTrue(all(t.startswith("☐") for t, _ in self.buttons[-1][:2]))
        self.route("stgo:awg2")
        self.assertEqual(self.calls, [])     # удалять нечего, до ядра не дошли

    def test_check_all_button_returns_everyone(self):
        self.route("stale:awg2:0")
        self.press("Снять все")
        self.press("Отметить все")
        self.assertTrue(all(t.startswith("☑") for t, _ in self.buttons[-1][:2]))
        self.route("stgo:awg2")
        self.assertEqual(self.calls, [("awg2", ["A=", "B="])])

    def test_check_all_button_appears_only_when_something_unchecked(self):
        self.route("stale:awg2:0")
        labels = [t for t, _ in self.buttons[-1]]
        self.assertTrue(any("Снять все" in t for t in labels))
        self.assertFalse(any("Отметить все" in t for t in labels))

    def test_report_and_state_cleanup(self):
        self.route("stgo:awg2")
        self.assertIn("Удалено 2 из 2", self.edits[-1])
        self.assertIn("Ната", self.edits[-1])
        self.assertNotIn("A=", botmod.STATE["clients"])

    def test_admins_told_once(self):
        self.route("stgo:awg2")
        self.assertEqual(len(self.notes), 1)
        self.assertIn("Ната", self.notes[0])
        self.assertIn("Петя", self.notes[0])

    def test_stop_on_error_reported(self):
        self.result = {"tunnel": "awg2", "deleted": ["A="], "failed": "B=",
                       "error": "Пир не удалился", "total": 2,
                       "backup": "/opt/awgbot/backups/20260807-120000_before-cleanup"}
        self.route("stgo:awg2")
        self.assertIn("Удалено 1 из 2", self.edits[-1])
        self.assertIn("остановлена", self.edits[-1])
        self.assertIn("Петя", self.edits[-1])

    def test_confirm_screen_warns(self):
        self.route("stdel:awg2")
        txt = self.edits[-1]
        self.assertIn("не ботом", txt)       # Петя не из state.json
        self.assertIn("ни разу", txt)        # Ната без рукопожатия
        self.assertTrue(any("Да, удалить (2)" in b for b in self.kbs[-1]))

    def test_nothing_stale_says_so(self):
        self.clients = [sc("C=", "Живой", "10.8.1.4", idle=600)]
        self.route("stale:awg2:0")
        self.assertIn("Таких конфигов нет", self.edits[-1])


class TestAccessRules(unittest.TestCase):
    """Права: владелец приглашает и разжаловывает, остальные админы — нет."""

    def setUp(self):
        self._state = dict(botmod.STATE)
        botmod.STATE["admins"] = [111, 222]
        botmod.STATE["owner"] = 111
        self.addCleanup(lambda: botmod.STATE.update(self._state))

    def test_admins(self):
        self.assertTrue(botmod.is_admin(111))
        self.assertTrue(botmod.is_admin(222))
        self.assertFalse(botmod.is_admin(333))

    def test_owner(self):
        self.assertTrue(botmod.is_owner(111))
        self.assertFalse(botmod.is_owner(222))

    def test_menu_hides_access_from_plain_admin(self):
        def texts(uid):
            seen = []
            def grab(chat, mid, text, kb):
                seen.extend(b.text for row in kb.keyboard for b in row)
            orig = botmod.safe_edit
            botmod.safe_edit = grab
            try:
                botmod.render_settings(1, 2, uid)
            finally:
                botmod.safe_edit = orig
            return seen
        self.assertTrue(any("Доступ" in t for t in texts(111)))
        self.assertFalse(any("Доступ" in t for t in texts(222)))


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestCheckTerms(unittest.TestCase):
    """Сторож сроков: гасит по истечении, предупреждает за сутки, и то и другое
    ровно по одному разу."""

    def setUp(self):
        self.disabled, self.notes = [], []
        self._orig = (awgctl.disable_client, awgctl.disabled_of, awgctl.audit,
                      botmod.notify_admins, botmod.save_state, botmod.STATE["clients"])
        awgctl.disable_client = self.fake_disable
        awgctl.disabled_of = lambda tkey: {}
        awgctl.audit = lambda msg: None
        botmod.notify_admins = lambda text, except_uid=None: self.notes.append(text)
        botmod.save_state = lambda: None
        botmod.STATE["clients"] = {}
        self.addCleanup(self.restore)

    def restore(self):
        (awgctl.disable_client, awgctl.disabled_of, awgctl.audit,
         botmod.notify_admins, botmod.save_state, botmod.STATE["clients"]) = self._orig

    def fake_disable(self, tkey, pub, name="", reason="manual"):
        self.disabled.append((tkey, pub, reason))
        return {"tunnel": tkey, "pub": pub, "ip": "10.8.1.5", "name": name, "reason": reason}

    def client(self, pub, expires, **kw):
        rec = {"pub": pub, "name": "Клиент " + pub, "ip": "10.8.1.5",
               "tunnel": "awg3", "expires": expires, "days": 30}
        rec.update(kw)
        botmod.STATE["clients"][pub] = rec
        return rec

    def test_expired_is_disabled_with_reason(self):
        self.client("A=", time.time() - 60)
        botmod.check_terms()
        self.assertEqual(self.disabled, [("awg3", "A=", "term")])
        self.assertIn("Отключены по истечении срока", self.notes[0])

    def test_long_overdue_is_caught_up(self):
        """Бот лежал неделю — при старте всё равно должен погасить."""
        self.client("A=", time.time() - 7 * DAY)
        botmod.check_terms()
        self.assertEqual(len(self.disabled), 1)

    def test_unlimited_is_never_touched(self):
        self.client("A=", None, days=0)
        botmod.check_terms()
        self.assertEqual((self.disabled, self.notes), ([], []))

    def test_far_from_expiry_is_silent(self):
        self.client("A=", time.time() + 5 * DAY)
        botmod.check_terms()
        self.assertEqual((self.disabled, self.notes), ([], []))

    def test_warned_once_a_day_before(self):
        rec = self.client("A=", time.time() + 3600)
        botmod.check_terms()
        self.assertEqual(self.disabled, [])
        self.assertIn("Завтра заканчивается срок", self.notes[0])
        self.assertTrue(rec["warned"])

    def test_warning_is_not_repeated(self):
        self.client("A=", time.time() + 3600)
        botmod.check_terms()
        botmod.check_terms()
        self.assertEqual(len(self.notes), 1)

    def test_already_disabled_is_skipped(self):
        """Отключённого гасить второй раз нельзя — это была бы ошибка awgctl."""
        self.client("A=", time.time() - 60)
        awgctl.disabled_of = lambda tkey: {"A=": {"ip": "10.8.1.5"}}
        botmod.check_terms()
        self.assertEqual(self.disabled, [])

    def test_new_term_clears_the_warning(self):
        rec = self.client("A=", time.time() + 3600)
        botmod.check_terms()
        self.assertTrue(rec.get("warned"))
        botmod.set_term("A=", 30)
        self.assertNotIn("warned", botmod.STATE["clients"]["A="])

    def test_failure_of_one_does_not_stop_the_rest(self):
        def boom(tkey, pub, name="", reason="manual"):
            if pub == "A=":
                raise AwgError("туннель недоступен")
            return self.fake_disable(tkey, pub, name, reason)
        awgctl.disable_client = boom
        self.client("A=", time.time() - 60)
        self.client("B=", time.time() - 60)
        botmod.check_terms()
        self.assertEqual([d[1] for d in self.disabled], ["B="])


class TestClosedTunnel(unittest.TestCase):
    """49778 закрыт для новых выдач, но остаётся под полным управлением."""

    def setUp(self):
        self.shot = {}
        self._orig = botmod.safe_edit
        botmod.safe_edit = self.fake_edit
        botmod.bot.answer_callback_query = lambda *a, **kw: None
        self.addCleanup(lambda: setattr(botmod, "safe_edit", self._orig))

    def fake_edit(self, chat, mid, text, kb):
        self.shot["text"] = text
        self.shot["btns"] = [(b.text, b.callback_data) for row in kb.keyboard for b in row]

    def route(self, data):
        botmod.route(FakeCall(111, data), 42, 7, data)

    def test_closed_tunnel_is_not_offered(self):
        self.route("new")
        cbs = [cb for _, cb in self.shot["btns"] if cb.startswith("new_t:")]
        self.assertEqual(cbs, ["new_t:awg3"])

    def test_new_screen_has_no_extra_text(self):
        """Экран выбора — только заголовок; имя/порт/особенность лежат в кнопках."""
        self.route("new")
        self.assertEqual(self.shot["text"], "➕ <b>Новый конфиг</b>")
        self.assertNotIn("49778", " ".join(t for t, _ in self.shot["btns"]))

    def test_direct_press_on_closed_is_refused(self):
        """Кнопка из вчерашнего сообщения не должна заводить нового клиента."""
        self.route("new_t:awg2")
        self.assertIn("закрыт для новых", self.shot["text"])
        self.assertNotIn(111, botmod.PENDING)

    def test_creation_on_closed_is_refused_at_the_last_step(self):
        botmod.DRAFTS[111] = {"tunnel": "awg2", "name": "Тест", "ip": "10.8.1.99", "days": 0}
        created = []
        orig, awgctl.add_client = awgctl.add_client, lambda *a, **kw: created.append(a)
        try:
            self.route("mkgo:awg2:wg")
        finally:
            awgctl.add_client = orig
            botmod.DRAFTS.pop(111, None)
        self.assertEqual(created, [])
        self.assertIn("закрыт для новых", self.shot["text"])

    def test_management_of_closed_tunnel_is_untouched(self):
        """Закрытие касается только выдачи: туннель на месте, экраны управления
        по нему открываются и ничего про закрытие не знают."""
        t = awgctl.TUNNELS["awg2"]
        self.assertFalse(t.accepts_new)
        self.assertEqual((t.container, t.port), ("amnezia-awg2", 49778))
        orig, awgctl.list_clients = awgctl.list_clients, lambda tkey: []
        try:
            self.route("list:all:awg2:0")
        finally:
            awgctl.list_clients = orig
        self.assertIn("Все конфиги", self.shot["text"])
        self.assertNotIn("закрыт", self.shot["text"])
