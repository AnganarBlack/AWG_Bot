# -*- coding: utf-8 -*-
"""Юнит-тесты ядра awgctl. Ни docker, ни сеть не трогаются: всё, что ходит в
контейнер, подменяется. Запускать на сервере — awgctl тянет fcntl.

    /opt/awgbot/venv/bin/python -m unittest discover -s tests -v
"""
import dataclasses
import datetime
import importlib.util
import json
import os
import shutil
import struct
import sys
import tempfile
import time
import unittest
import zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import awgctl
from awgctl import AwgError, TUNNELS

import fixtures   # до PLAIN: подменяет TUNNELS на тестовый набор

# Боевого необфусцированного туннеля больше нет (49849 убран 07.09.2026), но код
# такой режим поддерживает — держим синтетический, чтобы ветка не осталась без
# проверки.
PLAIN = dataclasses.replace(
    TUNNELS["awg2"], key="plain", container="amnezia-plain", iface="wg0", tool="wg",
    port=49849, obfuscated=False, vpn_container="amnezia-wireguard",
    vpn_proto="wireguard", title="Чистый WireGuard")


def load_decode_vpn():
    """Декодер vpn:// из tools/decode-vpn.py — имя с дефисом, обычный import не берёт."""
    here = os.path.dirname(os.path.abspath(__file__))
    for path in (os.path.join(here, "decode-vpn.py"),
                 os.path.join(os.path.dirname(here), "tools", "decode-vpn.py")):
        if os.path.exists(path):
            spec = importlib.util.spec_from_file_location("decode_vpn", path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    raise unittest.SkipTest("decode-vpn.py рядом не найден")


class ReadFilePatch(unittest.TestCase):
    """Общая подмена чтения файлов из контейнера."""

    def setUp(self):
        self._orig = awgctl.read_file
        awgctl.read_file = fixtures.fake_read_file()

    def tearDown(self):
        awgctl.read_file = self._orig


# --------------------------------------------------------------------------
# разбор серверного конфига
# --------------------------------------------------------------------------

class TestParseConf(unittest.TestCase):

    def setUp(self):
        self.sc = awgctl.parse_conf(fixtures.AWG2_CONF)

    def test_peers_found(self):
        self.assertEqual(len(self.sc.peers), 4)
        self.assertEqual([p.ip for p in self.sc.peers],
                         ["10.8.1.2", "10.8.1.10", "10.8.1.9", "10.8.1.50"])

    def test_peer_fields(self):
        p = self.sc.peers[0]
        self.assertEqual(p.pubkey, "PEER0000000000000000000000000000000000000A=")
        self.assertEqual(p.psk, fixtures.SRV_PSK_KEY)
        self.assertEqual(p.allowed, "10.8.1.2/32")

    def test_peer_without_psk(self):
        p = self.sc.peers[2]
        self.assertEqual(p.psk, "")
        self.assertEqual(p.ip, "10.8.1.9")

    def test_peer_raw_block_roundtrip(self):
        """raw нужен при удалении: из него собирается новый файл."""
        for p in self.sc.peers:
            self.assertTrue(p.raw.startswith("[Peer]\n"))
            self.assertIn(p.pubkey, p.raw)
            self.assertIn(p.allowed, p.raw)
            self.assertEqual(awgctl.parse_conf(p.raw).peers[0].pubkey, p.pubkey)

    def test_obfuscation_params_verbatim(self):
        """H1..H4 у AWG 2.0 — диапазоны, клиент обязан получить их дословно."""
        self.assertEqual(self.sc.params["H1"], "1951503578-2108307535")
        self.assertEqual(self.sc.params["H4"], "2145810605-2147200651")
        self.assertEqual(self.sc.params["Jc"], "4")
        self.assertEqual(self.sc.params["S3"], "29")

    def test_commented_i_params_read(self):
        """I1..I5 в конфиге сервера закомментированы, но нужны клиенту."""
        self.assertTrue(self.sc.params["I1"].startswith("<r 2>"))
        for k in ("I2", "I3", "I4", "I5"):
            self.assertEqual(self.sc.params[k], "")

    def test_empty_text(self):
        sc = awgctl.parse_conf("")
        self.assertEqual(sc.peers, [])
        self.assertEqual(sc.params, {})

    def test_no_peers(self):
        head = fixtures.AWG2_CONF.split("[Peer]")[0]
        self.assertEqual(awgctl.parse_conf(head).peers, [])


class TestPeerBlock(unittest.TestCase):

    def test_with_psk(self):
        b = awgctl.peer_block("PUB=", "PSK=", "10.8.1.7")
        self.assertEqual(b, "[Peer]\nPublicKey = PUB=\nPresharedKey = PSK=\n"
                            "AllowedIPs = 10.8.1.7/32\n")

    def test_without_psk(self):
        b = awgctl.peer_block("PUB=", "", "10.8.1.7")
        self.assertNotIn("PresharedKey", b)

    def test_parsed_back(self):
        p = awgctl.parse_conf(awgctl.peer_block("PUB=", "PSK=", "10.8.1.7")).peers[0]
        self.assertEqual((p.pubkey, p.psk, p.ip), ("PUB=", "PSK=", "10.8.1.7"))


# --------------------------------------------------------------------------
# клиентский .conf
# --------------------------------------------------------------------------

class TestBuildConf(ReadFilePatch):

    def build(self, tkey="awg2", **kw):
        t = tkey if isinstance(tkey, awgctl.Tunnel) else TUNNELS[tkey]
        return awgctl.build_conf(
            t, fixtures.CLIENT_PRIV, "10.8.1.77",
            fixtures.SRV_PUB_KEY, fixtures.SRV_PSK_KEY, **kw)

    def test_interface_section(self):
        text = self.build()
        self.assertIn("Address = 10.8.1.77/32", text)
        self.assertIn("PrivateKey = %s" % fixtures.CLIENT_PRIV, text)
        self.assertIn("DNS = 1.1.1.1, 1.0.0.1", text)

    def test_peer_section(self):
        text = self.build()
        self.assertIn("PublicKey = %s" % fixtures.SRV_PUB_KEY, text)
        self.assertIn("PresharedKey = %s" % fixtures.SRV_PSK_KEY, text)
        self.assertIn("AllowedIPs = 0.0.0.0/0, ::/0", text)
        self.assertIn("Endpoint = 203.0.113.55:49778", text)
        self.assertIn("PersistentKeepalive = 25", text)

    def test_no_server_secrets_leak(self):
        """В клиентский конфиг не должно утечь ничего серверного."""
        text = self.build()
        self.assertNotIn("SERVERPRIVATEKEY", text)
        self.assertNotIn("ListenPort", text)
        self.assertNotIn("Address = 10.8.1.0/24", text)

    def test_obfuscation_copied(self):
        text = self.build()
        self.assertIn("H1 = 1951503578-2108307535", text)
        self.assertIn("Jc = 4", text)
        self.assertIn("S4 = 16", text)
        self.assertIn("I1 = <r 2>", text)

    def test_empty_i_dropped_by_default(self):
        """`awg setconf` падает на пустой строке `I2 =` — в отдельный .conf их не пишем."""
        text = self.build()
        for k in ("I2", "I3", "I4", "I5"):
            self.assertNotIn("%s =" % k, text)

    def test_empty_i_kept_for_amnezia(self):
        text = self.build(keep_empty_i=True)
        for k in ("I2", "I3", "I4", "I5"):
            self.assertIn("%s = \n" % k, text.replace("\r", ""))

    def test_dns_placeholder(self):
        text = self.build(dns_placeholder=True)
        self.assertIn("DNS = $PRIMARY_DNS, $SECONDARY_DNS", text)

    def test_plain_wireguard_has_no_obfuscation(self):
        """Чистый wireguard-go параметры обфускации не исполняет."""
        text = self.build(PLAIN)
        for k in ("Jc", "S1", "H1", "I1"):
            self.assertNotIn("%s =" % k, text)
        self.assertIn("Endpoint = 203.0.113.55:49849", text)

    def test_param_order(self):
        """Порядок Jc..I5 фиксирован — так же выглядит экспорт самой Amnezia."""
        text = self.build(keep_empty_i=True)
        pos = [text.index("\n%s = " % k) for k in awgctl.AWG_PARAM_ORDER]
        self.assertEqual(pos, sorted(pos))

    def test_header_protection_goes_to_client(self):
        """Ключ шифрования заголовков обязан совпадать с серверным — без него
        рукопожатия нет. DisableCookies — серверный, клиенту не выдаётся."""
        text = self.build()
        self.assertIn("\nHeaderProtectionKey = HPKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n", text)
        self.assertIn("\nRekeyAfterTime = 100-120\n", text)
        self.assertIn("\nContentPaddingAddition = 0-16\n", text)
        self.assertNotIn("DisableCookies", text)

    def test_endpoint_uses_live_listen_port_not_stale_constant(self):
        """ListenPort из awg0.conf важнее устаревшей константы Tunnel.port."""
        stale = awgctl.Tunnel(
            key="awg2", container="amnezia-awg2", iface="awg0",
            conf="/opt/amnezia/awg/awg0.conf", tool="awg", port=11111,
            obfuscated=True, vpn_container="amnezia-awg2", vpn_proto="awg",
            title="AmneziaWG 3.1 · порт 11111")
        text = self.build(stale)
        self.assertIn("Endpoint = 203.0.113.55:49778", text)
        self.assertNotIn(":11111", text)
        self.assertEqual(awgctl.listen_port(stale), 49778)
        self.assertEqual(awgctl.tunnel_title(stale), "AmneziaWG 3.1 · порт 49778")

    def test_listen_port_falls_back_to_tunnel_constant(self):
        def _read(t, path):
            if path == t.conf:
                return "[Interface]\nPrivateKey = X=\nAddress = 10.8.1.0/24\n"
            return fixtures.fake_read_file()(t, path)
        awgctl.read_file = _read
        t = TUNNELS["awg2"]  # в фикстуре port=49778
        self.assertEqual(awgctl.listen_port(t), 49778)
        self.assertEqual(awgctl.tunnel_title(t), t.title)

    def test_i_params_filled_when_only_i1_is_on_server(self):
        """Сервер держит только живой I1; vpn/.conf с keep_empty_i получают пустые I2..I5."""
        conf = "\n".join([
            "[Interface]",
            "PrivateKey = SERVERPRIVATEKEYAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "Address = 10.8.1.0/24",
            "ListenPort = 46102",
            "Jc = 4",
            "Jmin = 10",
            "Jmax = 50",
            "S1 = 12",
            "S2 = 12",
            "S3 = 12",
            "S4 = 12",
            "H1 = 1",
            "H2 = 2",
            "H3 = 3",
            "H4 = 4",
            "I1 = <b 0xc3><b 0x00000001><b 0x08><r 8><b 0x00><b 0x00><b 0x449e><r 4><r 1178>",
            "RandomTrailers = on",
            "HeaderProtectionKey = HPKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "ContentPaddingAddition = 32",
            "",
        ])
        orig = awgctl.read_file
        awgctl.read_file = lambda t, path, _c=conf, _o=orig: _c if path == t.conf else _o(t, path)
        t = TUNNELS["awg2"]
        text = awgctl.build_conf(
            t, fixtures.CLIENT_PRIV, "10.8.1.77",
            fixtures.SRV_PUB_KEY, fixtures.SRV_PSK_KEY)
        self.assertIn("I1 = <b 0xc3>", text)
        self.assertIn("ContentPaddingAddition = 32", text)
        self.assertIn("Endpoint = 203.0.113.55:46102", text)
        for k in ("I2", "I3", "I4", "I5"):
            self.assertNotIn("%s =" % k, text)
        kept = awgctl.build_conf(
            t, fixtures.CLIENT_PRIV, "10.8.1.77",
            fixtures.SRV_PUB_KEY, fixtures.SRV_PSK_KEY, keep_empty_i=True)
        for k in ("I2", "I3", "I4", "I5"):
            self.assertIn("%s = \n" % k, kept.replace("\r", ""))


# --------------------------------------------------------------------------
# нативный формат AmneziaVPN
# --------------------------------------------------------------------------

class TestVpnLink(ReadFilePatch):

    @classmethod
    def setUpClass(cls):
        cls.dv = load_decode_vpn()

    def link(self, tkey="awg2"):
        t = tkey if isinstance(tkey, awgctl.Tunnel) else TUNNELS[tkey]
        return awgctl.build_vpn_link(
            t, fixtures.CLIENT_PRIV, fixtures.CLIENT_PUB, "10.8.1.77",
            fixtures.SRV_PUB_KEY, fixtures.SRV_PSK_KEY, "Anganar NL")

    def test_qcompress_matches_qt(self):
        raw = "проверка".encode("utf-8") * 10
        packed = awgctl.qcompress(raw)
        self.assertEqual(struct.unpack(">I", packed[:4])[0], len(raw))
        self.assertEqual(zlib.decompress(packed[4:]), raw)

    def test_url_is_base64url(self):
        link = self.link()
        self.assertTrue(link.startswith("vpn://"))
        body = link[6:]
        self.assertNotIn("+", body)
        self.assertNotIn("/", body)
        self.assertNotIn("=", body)

    def test_roundtrip_through_decode_vpn(self):
        obj = self.dv.decode(self.link())
        self.assertEqual(obj["hostName"], "203.0.113.55")
        self.assertEqual(obj["dns1"], "1.1.1.1")
        self.assertEqual(obj["dns2"], "1.0.0.1")
        self.assertEqual(obj["description"], "Anganar NL")
        self.assertEqual(obj["defaultContainer"], "amnezia-awg2")
        self.assertEqual(obj["containers"][0]["container"], "amnezia-awg2")

    def test_protocol_block(self):
        proto = self.dv.decode(self.link())["containers"][0]["awg"]
        self.assertEqual(proto["port"], "49778")          # строкой, как у Amnezia
        self.assertEqual(proto["protocol_version"], "3.1")  # AWG2_CONF имеет маркеры 3.1
        self.assertEqual(proto["transport_proto"], "udp")
        self.assertEqual(proto["subnet_address"], "10.8.1.0")
        self.assertEqual(proto["H1"], "1951503578-2108307535")
        self.assertEqual(proto["Jc"], "4")

    def test_last_config_is_nested_json_string(self):
        proto = self.dv.decode(self.link())["containers"][0]["awg"]
        self.assertIsInstance(proto["last_config"], str)
        lc = json.loads(proto["last_config"])
        self.assertEqual(lc["client_ip"], "10.8.1.77")
        self.assertEqual(lc["clientId"], fixtures.CLIENT_PUB)
        self.assertEqual(lc["client_pub_key"], fixtures.CLIENT_PUB)
        self.assertEqual(lc["client_priv_key"], fixtures.CLIENT_PRIV)
        self.assertEqual(lc["server_pub_key"], fixtures.SRV_PUB_KEY)
        self.assertEqual(lc["psk_key"], fixtures.SRV_PSK_KEY)
        self.assertEqual(lc["port"], 49778)               # тут числом
        self.assertEqual(lc["mtu"], "1280")
        self.assertEqual(lc["persistent_keep_alive"], "25")
        self.assertEqual(lc["allowed_ips"], ["0.0.0.0/0", "::/0"])
        self.assertEqual(lc["hostName"], "203.0.113.55")

    def test_embedded_conf_has_dns_placeholder(self):
        """DNS в last_config.config приложение подставляет само из dns1/dns2."""
        lc = json.loads(self.dv.decode(self.link())["containers"][0]["awg"]["last_config"])
        self.assertIn("DNS = $PRIMARY_DNS, $SECONDARY_DNS", lc["config"])
        self.assertIn("I2 = ", lc["config"])              # экспорт Amnezia их держит
        self.assertIn("Address = 10.8.1.77/32", lc["config"])

    def test_plain_wireguard_container(self):
        obj = self.dv.decode(self.link(PLAIN))
        self.assertEqual(obj["defaultContainer"], "amnezia-wireguard")
        proto = obj["containers"][0]["wireguard"]
        self.assertEqual(proto["port"], "49849")
        self.assertNotIn("protocol_version", proto)
        self.assertNotIn("H1", proto)
        lc = json.loads(proto["last_config"])
        self.assertNotIn("Jc =", lc["config"])

    def test_vpn_uses_live_port_and_empty_i_when_only_i1_set(self):
        conf = "\n".join([
            "[Interface]",
            "PrivateKey = SERVERPRIVATEKEYAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "Address = 10.8.1.0/24",
            "ListenPort = 46102",
            "Jc = 4",
            "Jmin = 10",
            "Jmax = 50",
            "S1 = 12",
            "H1 = 1",
            "H2 = 2",
            "H3 = 3",
            "H4 = 4",
            "I1 = <b 0xc3><b 0x00000001>",
            "HeaderProtectionKey = HPKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "ContentPaddingAddition = 32",
            "",
        ])
        orig = awgctl.read_file
        awgctl.read_file = lambda t, path, _c=conf, _o=orig: _c if path == t.conf else _o(t, path)
        proto = self.dv.decode(self.link())["containers"][0]["awg"]
        self.assertEqual(proto["port"], "46102")
        self.assertEqual(proto["protocol_version"], "3.1")
        self.assertEqual(proto["I1"], "<b 0xc3><b 0x00000001>")
        self.assertEqual(proto.get("I2", ""), "")
        self.assertEqual(proto.get("I3", ""), "")
        self.assertEqual(proto.get("I4", ""), "")
        self.assertEqual(proto.get("I5", ""), "")
        self.assertEqual(proto["ContentPaddingAddition"], "32")
        lc = json.loads(proto["last_config"])
        self.assertEqual(lc["port"], 46102)
        self.assertIn("I1 = <b 0xc3><b 0x00000001>", lc["config"])
        self.assertIn("I2 = ", lc["config"])
        self.assertIn("ContentPaddingAddition = 32", lc["config"])
        self.assertIn("Endpoint = 203.0.113.55:46102", lc["config"])

    def test_protocol_version_stays_2_without_awg3_markers(self):
        """Как у AWG 2.0: Jc/H/S есть, маркеров 3.1 нет — в vpn:// остаётся \"2\"."""
        conf = "\n".join([
            "[Interface]",
            "PrivateKey = SERVERPRIVATEKEYAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "Address = 10.8.1.0/24",
            "ListenPort = 49778",
            "Jc = 4",
            "Jmin = 10",
            "Jmax = 50",
            "S1 = 125",
            "S2 = 149",
            "H1 = 1951503578-2108307535",
            "H2 = 2140004713-2140330286",
            "H3 = 2142568930-2144938818",
            "H4 = 2145810605-2147200651",
            "",
        ])
        orig = awgctl.read_file
        awgctl.read_file = lambda t, path, _c=conf, _o=orig: _c if path == t.conf else _o(t, path)
        proto = self.dv.decode(self.link())["containers"][0]["awg"]
        self.assertEqual(proto["protocol_version"], "2")
        self.assertEqual(proto["port"], "49778")


# --------------------------------------------------------------------------
# выбор адреса
# --------------------------------------------------------------------------

class TestNextFreeIp(unittest.TestCase):

    def use(self, ips):
        # исходную функцию запоминаем один раз: повторный use() в том же тесте
        # иначе запомнил бы уже подменённую, и подмена утекла бы в другие тесты
        if not hasattr(self, "_orig"):
            self._orig = awgctl.used_ips
            self.addCleanup(lambda: setattr(awgctl, "used_ips", self._orig))
        awgctl.used_ips = lambda *a, **k: set(ips)

    def test_first_free(self):
        self.use([])
        self.assertEqual(awgctl.next_free_ip(), "10.8.1.2")

    def test_skips_used(self):
        self.use(["10.8.1.%d" % n for n in range(2, 20)])
        self.assertEqual(awgctl.next_free_ip(), "10.8.1.20")

    def test_never_gives_reserved(self):
        """0 — сеть, 1 — админ Amnezia, 255 — broadcast."""
        busy = {"10.8.1.%d" % n for n in range(2, 255)} - {"10.8.1.254"}
        self.use(busy)
        self.assertEqual(awgctl.next_free_ip(), "10.8.1.254")
        self.use({"10.8.1.%d" % n for n in range(2, 255)})
        with self.assertRaises(AwgError):
            awgctl.next_free_ip()

    def test_reserved_octets_declared(self):
        self.assertEqual(awgctl.RESERVED_LAST_OCTETS, {0, 1, 255})


# --------------------------------------------------------------------------
# сортировка списка
# --------------------------------------------------------------------------

def client(name, ip, named=None):
    return {"name": name, "ip": ip, "named": bool(name) if named is None else named}


class TestSorting(unittest.TestCase):

    def test_ip_key(self):
        self.assertEqual(awgctl.ip_key("10.8.1.9"), [10, 8, 1, 9])
        self.assertEqual(awgctl.ip_key("мусор"), [999])
        self.assertEqual(awgctl.ip_key(None), [999])
        self.assertLess(awgctl.ip_key("10.8.1.9"), awgctl.ip_key("10.8.1.10"))

    def test_named_before_unnamed(self):
        items = [client("", "10.8.1.2", named=False), client("Яна", "10.8.1.90")]
        got = [c["name"] for c in sorted(items, key=awgctl.client_sort_key)]
        self.assertEqual(got, ["Яна", ""])

    def test_alphabetical_case_insensitive(self):
        items = [client("яблоко", "10.8.1.5"), client("Абрикос", "10.8.1.6"),
                 client("банан", "10.8.1.7"), client("Дом", "10.8.1.8")]
        got = [c["name"] for c in sorted(items, key=awgctl.client_sort_key)]
        self.assertEqual(got, ["Абрикос", "банан", "Дом", "яблоко"])

    def test_yo_sorted_as_ye(self):
        """«ё» в юникоде идёт после «я» — без нормализации «Ёлка» уезжала в конец."""
        self.assertEqual(awgctl.name_key("Ёлка"), "елка")
        items = [client("яблоко", "10.8.1.5"), client("Ёлка", "10.8.1.6"),
                 client("Енот", "10.8.1.7"), client("Жук", "10.8.1.8")]
        got = [c["name"] for c in sorted(items, key=awgctl.client_sort_key)]
        self.assertEqual(got, ["Ёлка", "Енот", "Жук", "яблоко"])

    def test_unnamed_sorted_by_ip_numerically(self):
        items = [client("", "10.8.1.100", named=False), client("", "10.8.1.9", named=False),
                 client("", "10.8.1.20", named=False)]
        got = [c["ip"] for c in sorted(items, key=awgctl.client_sort_key)]
        self.assertEqual(got, ["10.8.1.9", "10.8.1.20", "10.8.1.100"])

    def test_same_name_sorted_by_ip(self):
        items = [client("Ната", "10.8.1.30"), client("Ната", "10.8.1.4")]
        got = [c["ip"] for c in sorted(items, key=awgctl.client_sort_key)]
        self.assertEqual(got, ["10.8.1.4", "10.8.1.30"])


# --------------------------------------------------------------------------
# сборка списка клиентов и сверка целостности
# --------------------------------------------------------------------------

def snap(peers, runtime, table):
    conf = awgctl.ServerConf(peers=[awgctl.Peer(pubkey=k, allowed="%s/32" % ip)
                                    for k, ip in peers])
    return awgctl.Snapshot(conf=conf, runtime=runtime, table=table)


def rt(ip, handshake=0, rx=0, tx=0):
    return {"psk": "", "endpoint": "", "allowed": "%s/32" % ip,
            "handshake": handshake, "rx": rx, "tx": tx, "keepalive": "25"}


class TestListClients(unittest.TestCase):

    def setUp(self):
        self._orig = awgctl.snapshot
        self.snapshot = snap(
            peers=[("A=", "10.8.1.2"), ("B=", "10.8.1.10"), ("C=", "10.8.1.9")],
            runtime={"A=": rt("10.8.1.2", handshake=int(time.time()) - 60,
                              rx=2048, tx=1024),
                     "C=": rt("10.8.1.9"),
                     "Z=": rt("10.8.1.66")},          # есть в памяти, нет в файле
            table=[{"clientId": "A=", "userData": {"clientName": "Ната"}},
                   {"clientId": "B=", "userData": {"clientName": "андрей"}}],
        )
        awgctl.snapshot = lambda t: self.snapshot
        self.addCleanup(lambda: setattr(awgctl, "snapshot", self._orig))
        self.res = awgctl.list_clients("awg2")
        self.by = {c["pub"]: c for c in self.res}

    def test_all_peers_present(self):
        self.assertEqual(set(self.by), {"A=", "B=", "C=", "Z="})

    def test_names_from_table(self):
        self.assertEqual(self.by["A="]["name"], "Ната")
        self.assertTrue(self.by["A="]["named"])
        self.assertEqual(self.by["C="]["name"], "(без имени)")
        self.assertFalse(self.by["C="]["named"])

    def test_runtime_only_peer_flagged(self):
        """Пир, живущий только в памяти, пропадёт при рестарте — его видно."""
        z = self.by["Z="]
        self.assertEqual(z["name"], "(только в памяти!)")
        self.assertTrue(z["in_runtime"])
        self.assertFalse(z["in_table"])
        self.assertEqual(z["ip"], "10.8.1.66")

    def test_file_only_peer_flagged(self):
        self.assertFalse(self.by["B="]["in_runtime"])
        self.assertTrue(self.by["B="]["in_table"])

    def test_traffic_and_idle(self):
        self.assertEqual((self.by["A="]["rx"], self.by["A="]["tx"]), (2048, 1024))
        self.assertLess(self.by["A="]["idle"], 300)
        self.assertIsNone(self.by["C="]["idle"])

    def test_sorted_named_first(self):
        # регистр не влияет: «андрей» раньше «Наты» по алфавиту, а не из-за строчной буквы
        self.assertEqual([c["name"] for c in self.res][:2], ["андрей", "Ната"])
        self.assertEqual([c["ip"] for c in self.res][2:], ["10.8.1.9", "10.8.1.66"])


class TestIntegrityCheck(unittest.TestCase):

    def guard(self, before, after, added=(), removed=()):
        awgctl._assert_untouched(before, after, set(added), set(removed))

    def test_clean_add(self):
        before = snap([("A=", "10.8.1.2")], {"A=": rt("10.8.1.2")}, [])
        after = snap([("A=", "10.8.1.2"), ("N=", "10.8.1.3")],
                     {"A=": rt("10.8.1.2"), "N=": rt("10.8.1.3")}, [])
        self.guard(before, after, added=["N="])

    def test_clean_delete(self):
        before = snap([("A=", "10.8.1.2"), ("B=", "10.8.1.3")],
                      {"A=": rt("10.8.1.2"), "B=": rt("10.8.1.3")}, [])
        after = snap([("A=", "10.8.1.2")], {"A=": rt("10.8.1.2")}, [])
        self.guard(before, after, removed=["B="])

    def test_foreign_peer_lost_in_file(self):
        before = snap([("A=", "10.8.1.2"), ("B=", "10.8.1.3")],
                      {"A=": rt("10.8.1.2"), "B=": rt("10.8.1.3")}, [])
        after = snap([("A=", "10.8.1.2")],
                     {"A=": rt("10.8.1.2"), "B=": rt("10.8.1.3")}, [])
        with self.assertRaises(AwgError):
            self.guard(before, after, removed=["A="])

    def test_foreign_peer_lost_in_runtime(self):
        before = snap([("A=", "10.8.1.2")], {"A=": rt("10.8.1.2")}, [])
        after = snap([("A=", "10.8.1.2")], {}, [])
        with self.assertRaises(AwgError):
            self.guard(before, after)

    def test_unexpected_peer_appeared(self):
        before = snap([("A=", "10.8.1.2")], {"A=": rt("10.8.1.2")}, [])
        after = snap([("A=", "10.8.1.2"), ("X=", "10.8.1.9")],
                     {"A=": rt("10.8.1.2")}, [])
        with self.assertRaises(AwgError):
            self.guard(before, after)

    def test_integrity_report(self):
        self._orig = awgctl.snapshot
        awgctl.snapshot = lambda t: snap(
            [("A=", "10.8.1.2"), ("B=", "10.8.1.3")],
            {"A=": rt("10.8.1.2")},
            [{"clientId": "A=", "userData": {"clientName": "Ната"}}])
        self.addCleanup(lambda: setattr(awgctl, "snapshot", self._orig))
        r = awgctl.integrity("awg2")
        self.assertEqual((r["file"], r["runtime"], r["table"]), (2, 1, 1))
        self.assertEqual(r["file_not_runtime"], ["B="])
        self.assertEqual(r["file_not_table"], ["B="])
        self.assertFalse(r["ok"])

    def test_integrity_ok(self):
        self._orig = awgctl.snapshot
        awgctl.snapshot = lambda t: snap(
            [("A=", "10.8.1.2")], {"A=": rt("10.8.1.2")},
            [{"clientId": "A=", "userData": {"clientName": "Ната"}}])
        self.addCleanup(lambda: setattr(awgctl, "snapshot", self._orig))
        self.assertTrue(awgctl.integrity("awg2")["ok"])


# --------------------------------------------------------------------------
# отбор молчащих конфигов и пакетная чистка
# --------------------------------------------------------------------------

def stale_c(idle, pub="A=", name="кто-то", ip="10.8.1.5"):
    return {"pub": pub, "name": name, "ip": ip, "idle": idle}


DAY = 86400


class TestLastSeen(unittest.TestCase):
    """Своя память об активности. Без неё перезапуск контейнера туннеля делает
    всех пиров «ни разу не выходившими на связь» — весь смысл файла в этом."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._path, awgctl.LASTSEEN_PATH = awgctl.LASTSEEN_PATH, os.path.join(self.tmp, "lastseen.json")
        self._snap = awgctl.snapshot
        self.addCleanup(lambda: setattr(awgctl, "LASTSEEN_PATH", self._path))
        self.addCleanup(lambda: setattr(awgctl, "snapshot", self._snap))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def use(self, runtime):
        self.snapshot = snap(peers=[("A=", "10.8.1.2"), ("B=", "10.8.1.10")],
                             runtime=runtime, table=[])
        awgctl.snapshot = lambda t: self.snapshot

    def test_missing_file_is_not_an_error(self):
        self.assertEqual(awgctl.load_lastseen(), {})

    def test_broken_file_is_ignored(self):
        with open(awgctl.LASTSEEN_PATH, "w") as f:
            f.write("{это не json")
        self.assertEqual(awgctl.load_lastseen(), {})

    def test_value_only_grows(self):
        awgctl.record_seen("awg2", [{"pub": "A=", "handshake": 5000}])
        awgctl.record_seen("awg2", [{"pub": "A=", "handshake": 100}])
        self.assertEqual(awgctl.load_lastseen()["awg2"]["A="], 5000)

    def test_zero_handshake_does_not_erase_history(self):
        """Ровно случай перезапуска контейнера: в дампе нули, файл держит своё."""
        awgctl.record_seen("awg2", [{"pub": "A=", "handshake": 5000}])
        awgctl.record_seen("awg2", [{"pub": "A=", "handshake": 0}])
        self.assertEqual(awgctl.load_lastseen()["awg2"]["A="], 5000)

    def test_gone_peer_is_pruned(self):
        awgctl.record_seen("awg2", [{"pub": "A=", "handshake": 5000},
                                    {"pub": "B=", "handshake": 6000}])
        awgctl.record_seen("awg2", [{"pub": "B=", "handshake": 6000}])
        self.assertEqual(list(awgctl.load_lastseen()["awg2"]), ["B="])

    def test_forget_removes_one(self):
        awgctl.record_seen("awg2", [{"pub": "A=", "handshake": 5000},
                                    {"pub": "B=", "handshake": 6000}])
        awgctl.forget_seen("awg2", "A=")
        self.assertEqual(list(awgctl.load_lastseen()["awg2"]), ["B="])

    def test_stored_time_used_when_runtime_reset(self):
        seen = int(time.time()) - 3 * DAY
        awgctl.record_seen("awg2", [{"pub": "A=", "handshake": seen}])
        self.use({"A=": rt("10.8.1.2", handshake=0)})     # контейнер перезапустили
        c = {x["pub"]: x for x in awgctl.list_clients("awg2")}["A="]
        self.assertIsNotNone(c["idle"])
        self.assertAlmostEqual(c["idle"], 3 * DAY, delta=5)
        self.assertFalse(awgctl.is_stale(c))

    def test_runtime_wins_when_fresher(self):
        awgctl.record_seen("awg2", [{"pub": "A=", "handshake": int(time.time()) - 30 * DAY}])
        self.use({"A=": rt("10.8.1.2", handshake=int(time.time()) - 60)})
        c = {x["pub"]: x for x in awgctl.list_clients("awg2")}["A="]
        self.assertAlmostEqual(c["idle"], 60, delta=5)

    def test_never_seen_stays_never(self):
        self.use({"A=": rt("10.8.1.2", handshake=0)})
        c = {x["pub"]: x for x in awgctl.list_clients("awg2")}["A="]
        self.assertIsNone(c["idle"])


class TestStaleSelection(unittest.TestCase):
    """Порог ровно 14 дней, «никогда» — тоже кандидат. Решение владельца."""

    def test_threshold_is_exactly_two_weeks(self):
        self.assertEqual(awgctl.STALE_AFTER, 14 * DAY)

    def test_long_silence_is_candidate(self):
        self.assertTrue(awgctl.is_stale(stale_c(30 * DAY)))

    def test_exactly_fourteen_days_is_candidate(self):
        """Граница включительно: «не подключались 2 недели» — это и ровно две."""
        self.assertTrue(awgctl.is_stale(stale_c(14 * DAY)))

    def test_second_before_threshold_is_kept(self):
        self.assertFalse(awgctl.is_stale(stale_c(14 * DAY - 1)))

    def test_never_connected_is_candidate(self):
        self.assertTrue(awgctl.is_stale(stale_c(None)))

    def test_recently_seen_is_kept(self):
        self.assertFalse(awgctl.is_stale(stale_c(60)))
        self.assertFalse(awgctl.is_stale(stale_c(13 * DAY)))

    def test_filter_keeps_only_candidates_and_order(self):
        items = [stale_c(None, "N="), stale_c(DAY, "F="), stale_c(20 * DAY, "S="),
                 stale_c(14 * DAY, "E=")]
        self.assertEqual([c["pub"] for c in awgctl.stale_clients(items)],
                         ["N=", "S=", "E="])

    def test_empty_list(self):
        self.assertEqual(awgctl.stale_clients([]), [])

    def test_custom_threshold(self):
        items = [stale_c(3 * DAY, "A="), stale_c(10 * DAY, "B=")]
        self.assertEqual([c["pub"] for c in awgctl.stale_clients(items, 5 * DAY)], ["B="])


class DummyLock:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class TestDeleteMany(unittest.TestCase):
    """Пакетная чистка: один бэкап на пачку, останов на первой же ошибке."""

    def setUp(self):
        self.deleted, self.backups = [], []
        self._orig = (awgctl._delete_peer, awgctl.make_backup, awgctl.Lock, awgctl.audit)
        awgctl.Lock = DummyLock
        awgctl.audit = lambda msg: None
        awgctl.make_backup = self.fake_backup
        awgctl._delete_peer = self.fake_delete
        self.fail_on = None
        self.addCleanup(self.restore)

    def restore(self):
        (awgctl._delete_peer, awgctl.make_backup, awgctl.Lock, awgctl.audit) = self._orig

    def fake_backup(self, tag, *a, **k):
        self.backups.append(tag)
        return "/opt/awgbot/backups/20260807-120000_%s" % tag

    def fake_delete(self, t, pubkey):
        self.deleted.append(pubkey)
        if pubkey == self.fail_on:
            raise AwgError("пир не удалился")

    def test_all_deleted(self):
        res = awgctl.delete_many("awg2", ["A=", "B=", "C="])
        self.assertEqual(res["deleted"], ["A=", "B=", "C="])
        self.assertEqual((res["total"], res["error"], res["failed"]), (3, "", ""))

    def test_single_backup_for_whole_batch(self):
        awgctl.delete_many("awg2", ["A=", "B=", "C="])
        self.assertEqual(self.backups, ["before-cleanup"])

    def test_stops_on_first_error(self):
        self.fail_on = "B="
        res = awgctl.delete_many("awg2", ["A=", "B=", "C="])
        self.assertEqual(res["deleted"], ["A="])
        self.assertEqual(res["failed"], "B=")
        self.assertIn("не удалился", res["error"])
        # до третьего дело не дошло вовсе
        self.assertEqual(self.deleted, ["A=", "B="])

    def test_report_counts_x_of_y(self):
        self.fail_on = "A="
        res = awgctl.delete_many("awg2", ["A=", "B="])
        self.assertEqual((len(res["deleted"]), res["total"]), (0, 2))

    def test_empty_batch_is_harmless(self):
        res = awgctl.delete_many("awg2", [])
        self.assertEqual((res["deleted"], res["error"]), ([], ""))
        self.assertEqual(self.deleted, [])


class TestAdoptClient(unittest.TestCase):
    """Пир есть в туннеле, но не в clientsTable (аномалия 10.8.1.18 на 49849).
    Дописываем его в таблицу, туннель при этом не трогаем ни одной записью."""

    LOST = "WGPEER00000000000000000000000000000000000A="

    def setUp(self):
        self._orig = (awgctl.read_file, awgctl.write_file_atomic, awgctl.runtime_peers,
                      awgctl.make_backup, awgctl.Lock, awgctl.audit)
        self.table = []          # на 49849 таблицы для этого пира нет
        self.written, self.backups = [], []
        self.drop_writes = False
        awgctl.Lock = DummyLock
        awgctl.audit = lambda msg: None
        awgctl.make_backup = self.fake_backup
        awgctl.runtime_peers = self.fake_runtime
        awgctl.read_file = self.fake_read
        awgctl.write_file_atomic = self.fake_write
        self.addCleanup(self.restore)

    def restore(self):
        (awgctl.read_file, awgctl.write_file_atomic, awgctl.runtime_peers,
         awgctl.make_backup, awgctl.Lock, awgctl.audit) = self._orig

    def fake_backup(self, tag, *a, **k):
        self.backups.append(tag)
        return "/opt/awgbot/backups/20260807-120000_%s" % tag

    def fake_runtime(self, t):
        return {self.LOST: {"allowed": "10.8.1.18/32", "handshake": 0,
                            "rx": 0, "tx": 0, "keepalive": "off"}}

    def fake_read(self, t, path):
        if path == awgctl.CLIENTS_TABLE:
            return json.dumps(self.table)
        if path == t.conf:
            return fixtures.AWG1_CONF
        raise AssertionError("тест полез в неожиданный файл: %s" % path)

    def fake_write(self, t, path, content):
        self.written.append(path)
        if path != awgctl.CLIENTS_TABLE:
            raise AssertionError("adopt_client тронул туннель: %s" % path)
        if not self.drop_writes:
            self.table = json.loads(content)

    def test_peer_written_to_table(self):
        awgctl.adopt_client("awg3", self.LOST, "неизвестный, до бота")
        self.assertEqual(len(self.table), 1)
        e = self.table[0]
        self.assertEqual(e["clientId"], self.LOST)
        self.assertEqual(e["userData"]["clientName"], "неизвестный, до бота")
        self.assertEqual(e["userData"]["allowedIps"], "10.8.1.18/32")
        self.assertEqual(e["userData"]["allowed_ips"], "10.8.1.18/32")

    def test_ip_taken_from_conf(self):
        res = awgctl.adopt_client("awg3", self.LOST, "имя")
        self.assertEqual(res["ip"], "10.8.1.18")

    def test_explicit_ip_wins(self):
        awgctl.adopt_client("awg3", self.LOST, "имя", ip="10.8.1.99")
        self.assertEqual(self.table[0]["userData"]["allowedIps"], "10.8.1.99/32")

    def test_tunnel_files_not_touched(self):
        awgctl.adopt_client("awg3", self.LOST, "имя")
        self.assertEqual(self.written, [awgctl.CLIENTS_TABLE])

    def test_backup_before_edit(self):
        awgctl.adopt_client("awg3", self.LOST, "имя")
        self.assertEqual(self.backups, ["before-adopt"])

    def test_second_time_refused(self):
        awgctl.adopt_client("awg3", self.LOST, "имя")
        before = json.dumps(self.table)
        with self.assertRaises(AwgError):
            awgctl.adopt_client("awg3", self.LOST, "другое имя")
        self.assertEqual(json.dumps(self.table), before)

    def test_unknown_peer_refused(self):
        with self.assertRaises(AwgError):
            awgctl.adopt_client("awg3", "НЕТТАКОГОКЛЮЧА=", "имя")
        self.assertEqual((self.table, self.written, self.backups), ([], [], []))

    def test_ip_from_runtime_when_peer_only_in_memory(self):
        snap = awgctl.Snapshot(conf=awgctl.parse_conf("[Interface]\n"),
                               runtime=self.fake_runtime(None), table=[])
        self.assertEqual(awgctl.peer_ip(snap, self.LOST), "10.8.1.18")

    def test_table_restored_if_write_lost(self):
        self.drop_writes = True
        with self.assertRaises(AwgError):
            awgctl.adopt_client("awg3", self.LOST, "имя")
        self.assertEqual(self.table, [])
        # откат — это вторая запись в тот же файл, туннеля она тоже не касается
        self.assertEqual(self.written, [awgctl.CLIENTS_TABLE, awgctl.CLIENTS_TABLE])

    def test_integrity_clean_after_adopt(self):
        self.assertEqual(awgctl.integrity("awg3")["file_not_table"], [self.LOST])
        awgctl.adopt_client("awg3", self.LOST, "неизвестный, до бота")
        rep = awgctl.integrity("awg3")
        self.assertEqual(rep["file_not_table"], [])
        self.assertEqual((rep["file"], rep["runtime"], rep["table"]), (1, 1, 1))
        self.assertTrue(rep["ok"])


class TestClientsTable(ReadFilePatch):

    def test_name_map(self):
        table = awgctl.clients_table(TUNNELS["awg2"])
        names = awgctl.table_name_map(table)
        self.assertEqual(names["PEER0000000000000000000000000000000000000A="], "Ната телефон")
        self.assertEqual(names.get("нет такого"), None)

    def test_broken_json_raises(self):
        awgctl.read_file = lambda t, path: "{это не json"
        with self.assertRaises(AwgError):
            awgctl.clients_table(TUNNELS["awg2"])

    def test_empty_table(self):
        awgctl.read_file = lambda t, path: "\n"
        self.assertEqual(awgctl.clients_table(TUNNELS["awg2"]), [])


class TestTunnelsDeclared(unittest.TestCase):
    """Боевое описание туннелей — единственный источник правды для бота и генераторов."""

    def test_two_servers(self):
        """Встроенный список — только свой локальный сервер; адрес в код не зашит
        (AWGBOT_HOST или определяется сам). Остальные серверы — в servers.json."""
        self.assertEqual(set(awgctl.BUILTIN_TUNNELS), {"awg2"})
        self.assertFalse(awgctl.is_remote(awgctl.BUILTIN_TUNNELS["awg2"]))
        self.assertEqual(awgctl.BUILTIN_TUNNELS["awg2"].host, "")
        self.assertEqual(set(fixtures.PROD_TUNNELS), {"awg2", "riga"})   # набор для тестов

    def test_riga(self):
        t = fixtures.PROD_TUNNELS["riga"]
        self.assertEqual((t.container, t.iface, t.tool, t.port), ("amnezia-awg2", "awg0", "awg", 36747))
        self.assertEqual((t.server, t.host, t.ssh), ("Рига", "198.51.100.17", "root@198.51.100.17"))
        self.assertTrue(awgctl.is_remote(t))
        self.assertEqual(awgctl.host_of(t), "198.51.100.17")
        self.assertEqual(awgctl.moved_at_of(t), 0)
        self.assertTrue(t.accepts_new)

    def test_finland_is_local_and_keeps_key(self):
        t = fixtures.PROD_TUNNELS["awg2"]
        self.assertEqual(t.server, "Финляндия")
        self.assertFalse(awgctl.is_remote(t))
        self.assertEqual(t.host, "")          # Endpoint — общий HOST_NAME

    def test_awg2(self):
        t = fixtures.PROD_TUNNELS["awg2"]
        self.assertEqual((t.container, t.iface, t.tool, t.port), ("amnezia-awg2", "awg0", "awg", 46102))
        self.assertIn("46102", t.title)
        self.assertTrue(t.obfuscated)
        self.assertTrue(t.accepts_new)
        self.assertEqual(t.vpn_container, "amnezia-awg2")


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestDisableEnable(unittest.TestCase):
    """Отключение без удаления: пир снимается с туннеля, запись и бронь адреса
    остаются, включение возвращает всё как было."""

    PUB = "PEER0000000000000000000000000000000000000E="
    IP = "10.8.1.70"

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._orig = (awgctl.read_file, awgctl.write_file_atomic, awgctl.runtime_peers,
                      awgctl.make_backup, awgctl.Lock, awgctl.audit, awgctl.dexec,
                      awgctl.DISABLED_PATH, awgctl.LASTSEEN_PATH)
        self.conf = fixtures.AWG3_CONF
        self.table = [{"clientId": self.PUB,
                       "userData": {"clientName": "Тест", "allowedIps": self.IP + "/32"}}]
        awgctl.Lock = DummyLock
        awgctl.audit = lambda msg: None
        awgctl.make_backup = lambda tag, *a, **k: "/data/backups/20260907_%s" % tag
        awgctl.runtime_peers = self.fake_runtime
        awgctl.read_file = self.fake_read
        awgctl.write_file_atomic = self.fake_write
        awgctl.dexec = self.fake_dexec
        awgctl.DISABLED_PATH = os.path.join(self.tmp, "disabled.json")
        awgctl.LASTSEEN_PATH = os.path.join(self.tmp, "lastseen.json")
        self.addCleanup(self.restore)
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def restore(self):
        (awgctl.read_file, awgctl.write_file_atomic, awgctl.runtime_peers,
         awgctl.make_backup, awgctl.Lock, awgctl.audit, awgctl.dexec,
         awgctl.DISABLED_PATH, awgctl.LASTSEEN_PATH) = self._orig

    def fake_runtime(self, t):
        return {p.pubkey: {"allowed": "%s/32" % p.ip, "handshake": 0,
                           "rx": 0, "tx": 0, "keepalive": "off"}
                for p in awgctl.parse_conf(self.conf).peers}

    def fake_read(self, t, path):
        if path == awgctl.CLIENTS_TABLE:
            return json.dumps(self.table)
        if path == awgctl.SRV_PUB:
            return fixtures.SRV_PUB_KEY + "\n"
        if path == awgctl.SRV_PSK:
            return fixtures.SRV_PSK_KEY + "\n"
        return self.conf

    def fake_write(self, t, path, content):
        if path == awgctl.CLIENTS_TABLE:
            self.table = json.loads(content)
        else:
            self.conf = content

    def fake_dexec(self, container, cmd, stdin=None, check=True):
        return ("", "", 0)

    def peers(self):
        return [p.pubkey for p in awgctl.parse_conf(self.conf).peers]

    def test_disable_removes_peer_from_tunnel(self):
        awgctl.disable_client("awg3", self.PUB, "Тест")
        self.assertNotIn(self.PUB, self.peers())
        self.assertEqual(self.table, [])

    def test_disable_remembers_what_is_needed_to_return(self):
        awgctl.disable_client("awg3", self.PUB, "Тест")
        rec = awgctl.disabled_of("awg3")[self.PUB]
        self.assertEqual(rec["ip"], self.IP)
        self.assertEqual(rec["name"], "Тест")
        self.assertEqual(rec["psk"], fixtures.SRV_PSK_KEY)
        self.assertGreater(rec["at"], 0)

    def test_disabled_address_stays_reserved(self):
        """Главное свойство: иначе адрес уедет следующему клиенту."""
        awgctl.disable_client("awg3", self.PUB, "Тест")
        self.assertNotIn(self.PUB, self.peers())
        self.assertIn(self.IP, awgctl.used_ips())

    def test_enable_returns_same_address_and_keys(self):
        awgctl.disable_client("awg3", self.PUB, "Тест")
        res = awgctl.enable_client("awg3", self.PUB)
        self.assertEqual(res["ip"], self.IP)
        self.assertIn(self.PUB, self.peers())
        block = [p for p in awgctl.parse_conf(self.conf).peers if p.pubkey == self.PUB][0]
        self.assertEqual(block.ip, self.IP)
        self.assertEqual(block.psk, fixtures.SRV_PSK_KEY)
        self.assertEqual(awgctl.disabled_of("awg3"), {})

    def test_enable_restores_clients_table(self):
        awgctl.disable_client("awg3", self.PUB, "Тест")
        awgctl.enable_client("awg3", self.PUB)
        self.assertEqual(self.table[0]["clientId"], self.PUB)
        self.assertEqual(self.table[0]["userData"]["clientName"], "Тест")

    def test_enable_unknown_is_refused(self):
        with self.assertRaises(AwgError):
            awgctl.enable_client("awg3", "НЕТТАКОГО=")

    def test_disable_twice_is_refused(self):
        awgctl.disable_client("awg3", self.PUB, "Тест")
        with self.assertRaises(AwgError):
            awgctl.disable_client("awg3", self.PUB, "Тест")

    def test_disabled_shown_in_list(self):
        awgctl.disable_client("awg3", self.PUB, "Тест")
        by = {c["pub"]: c for c in awgctl.list_clients("awg3")}
        self.assertIn(self.PUB, by)
        c = by[self.PUB]
        self.assertTrue(c["disabled"])
        self.assertEqual(c["ip"], self.IP)
        self.assertFalse(c["in_runtime"])

    def test_disabled_is_not_a_cleanup_candidate(self):
        """Молчит по нашей воле — в «не подключались 2 недели» ему не место."""
        awgctl.disable_client("awg3", self.PUB, "Тест")
        cands = awgctl.stale_clients(awgctl.list_clients("awg3"))
        self.assertNotIn(self.PUB, [c["pub"] for c in cands])

    def test_live_clients_are_not_marked_disabled(self):
        self.assertTrue(all(c["disabled"] is False for c in awgctl.list_clients("awg3")))

    def test_delete_of_disabled_only_drops_the_record(self):
        awgctl.disable_client("awg3", self.PUB, "Тест")
        conf_before = self.conf
        awgctl.delete_client("awg3", self.PUB)
        self.assertEqual(awgctl.disabled_of("awg3"), {})
        self.assertEqual(self.conf, conf_before)      # туннель не трогали
        self.assertNotIn(self.IP, awgctl.used_ips())  # адрес освободился


class TestExpiry(unittest.TestCase):
    """Срок конфига. День выдачи — первый: выдали 11.09 со сроком 30, конфиг
    живёт по 10.10 включительно и гаснет в полночь по Москве с 10 на 11."""

    def msk(self, s):
        return datetime.datetime.strptime(s, "%Y-%m-%d %H:%M").replace(
            tzinfo=awgctl.MSK).timestamp()

    def test_zero_means_no_limit(self):
        self.assertIsNone(awgctl.expires_at(self.msk("2026-09-11 14:00"), 0))
        self.assertIsNone(awgctl.expires_at(self.msk("2026-09-11 14:00"), -5))

    def test_thirty_days_from_midday(self):
        got = awgctl.expires_at(self.msk("2026-09-11 14:00"), 30)
        self.assertEqual(got, self.msk("2026-10-11 00:00"))

    def test_time_of_day_does_not_matter(self):
        """Выдали в 00:05 или в 23:55 — гаснет в одну и ту же полночь."""
        a = awgctl.expires_at(self.msk("2026-09-11 00:05"), 30)
        b = awgctl.expires_at(self.msk("2026-09-11 23:55"), 30)
        self.assertEqual(a, b)

    def test_one_day_means_till_end_of_today(self):
        got = awgctl.expires_at(self.msk("2026-09-11 10:00"), 1)
        self.assertEqual(got, self.msk("2026-09-12 00:00"))

    def test_counted_in_moscow_not_utc(self):
        """Выдача в 23:30 по Москве — это 20:30 UTC того же дня. Считать надо по
        московскому календарю, иначе срок уедет на сутки."""
        got = awgctl.expires_at(self.msk("2026-09-11 23:30"), 7)
        self.assertEqual(got, self.msk("2026-09-18 00:00"))

    def test_crosses_month_and_year(self):
        self.assertEqual(awgctl.expires_at(self.msk("2026-12-20 12:00"), 30),
                         self.msk("2027-01-19 00:00"))

    def test_human_no_limit(self):
        self.assertEqual(awgctl.human_expiry(None), "без ограничения")

    def test_human_shows_last_working_day(self):
        exp = self.msk("2026-10-11 00:00")
        now = self.msk("2026-10-01 12:00")
        self.assertIn("10.10.2026", awgctl.human_expiry(exp, now))
        self.assertIn("9 дн", awgctl.human_expiry(exp, now))

    def test_human_hours_when_less_than_day(self):
        exp = self.msk("2026-10-11 00:00")
        self.assertIn("ч)", awgctl.human_expiry(exp, self.msk("2026-10-10 18:00")))

    def test_human_expired(self):
        exp = self.msk("2026-10-11 00:00")
        self.assertTrue(awgctl.human_expiry(exp, self.msk("2026-10-12 00:00")).startswith("истёк"))
