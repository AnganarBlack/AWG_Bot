# -*- coding: utf-8 -*-
"""Образцы данных для юнит-тестов.

Конфиг взят с живого сервера (структура и значения обфускации — реальные),
приватный ключ сервера и публичные ключи пиров заменены на выдуманные.
Именно на таком тексте бот читает параметры H1..H4 и I1..I5.
"""

# awg0.conf контейнера amnezia-awg2 (порт 49778, обфускация AWG 2.0)
AWG2_CONF = """[Interface]
PrivateKey = SERVERPRIVATEKEYAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.8.1.0/24
ListenPort = 49778
Jc = 4
Jmin = 10
Jmax = 50
S1 = 125
S2 = 149
S3 = 29
S4 = 16
H1 = 1951503578-2108307535
H2 = 2140004713-2140330286
H3 = 2142568930-2144938818
H4 = 2145810605-2147200651
# I1 = <r 2><b 0x858000010001000000000669636c6f756403636f6d>
# I2 =
# I3 =
# I4 =
# I5 =
RandomTrailers = on
HeaderProtectionKey = HPKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
ContentPaddingAddition = 0-16
AdvancedSecurity = on
RekeyAfterTime = 100-120
RekeyTimeout = 3-7
RejectAfterTime = 150-180
KeepaliveTimeout = 5-15
MaxHandshakeAttempts = 15-20
DisableCookies = on

[Peer]
PublicKey = PEER0000000000000000000000000000000000000A=
PresharedKey = PSKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
AllowedIPs = 10.8.1.2/32

[Peer]
PublicKey = PEER0000000000000000000000000000000000000B=
PresharedKey = PSKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
AllowedIPs = 10.8.1.10/32

[Peer]
PublicKey = PEER0000000000000000000000000000000000000C=
AllowedIPs = 10.8.1.9/32

[Peer]
PublicKey = PEER0000000000000000000000000000000000000D=
PresharedKey = PSKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
AllowedIPs = 10.8.1.50/32
"""

# awg0.conf контейнера amnezia-awg3 (порт 49900, AmneziaWG 3.1)
AWG3_CONF = """[Interface]
PrivateKey = SERVERPRIVATEKEYCCCCCCCCCCCCCCCCCCCCCCCCCCC=
Address = 10.8.1.0/24
ListenPort = 49900
MTU = 1280
Jc = 6
Jmin = 9
Jmax = 64
S1 = 130
S2 = 104
S3 = 22
S4 = 16
H1 = 810907772-811185286
H2 = 1397951034-1398031580
H3 = 3113131368-3113353462
H4 = 3967593479-3967966358
RandomTrailers = on
DisableCookies = on

[Peer]
PublicKey = PEER0000000000000000000000000000000000000E=
PresharedKey = PSKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
AllowedIPs = 10.8.1.70/32
"""

# Конфиг убранного туннеля 49849. Боевого такого больше нет, остался для тестов
# необфусцированного режима, который код по-прежнему поддерживает.
AWG1_CONF = """[Interface]
PrivateKey = SERVERPRIVATEKEYBBBBBBBBBBBBBBBBBBBBBBBBBBB=
Address = 10.8.1.0/24
ListenPort = 49849
Jc = 3
Jmin = 10
Jmax = 50
S1 = 74
S2 = 103
H1 = 225161812
H2 = 326579933
H3 = 1715910979
H4 = 718797912

[Peer]
PublicKey = WGPEER00000000000000000000000000000000000A=
PresharedKey = PSKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
AllowedIPs = 10.8.1.18/32
"""

SRV_PUB_KEY = "SERVERPUBLICKEYAAAAAAAAAAAAAAAAAAAAAAAAAAA="
SRV_PSK_KEY = "PSKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
CLIENT_PRIV = "CLIENTPRIVATEKEYAAAAAAAAAAAAAAAAAAAAAAAAAA="
CLIENT_PUB = "CLIENTPUBLICKEYAAAAAAAAAAAAAAAAAAAAAAAAAAA="

CLIENTS_TABLE = [
    {"clientId": "PEER0000000000000000000000000000000000000A=",
     "userData": {"clientName": "Ната телефон", "allowedIps": "10.8.1.2/32"}},
    {"clientId": "PEER0000000000000000000000000000000000000B=",
     "userData": {"clientName": "андрей ноут", "allowedIps": "10.8.1.10/32"}},
    {"clientId": "PEER0000000000000000000000000000000000000D=",
     "userData": {"clientName": "Anganar NL", "allowedIps": "10.8.1.50/32"}},
]


def fake_read_file():
    """Подменяет awgctl.read_file: контейнеров в юнит-тестах нет."""
    import awgctl

    def _read(t, path):
        if path == t.conf:
            return {"awg2": AWG2_CONF, "awg3": AWG3_CONF}.get(t.key, AWG1_CONF)
        if path == awgctl.SRV_PUB:
            return SRV_PUB_KEY + "\n"
        if path == awgctl.SRV_PSK:
            return SRV_PSK_KEY + "\n"
        if path == awgctl.CLIENTS_TABLE:
            import json
            return json.dumps(CLIENTS_TABLE)
        raise AssertionError("тест полез в неожиданный файл: %s" % path)

    return _read


# ── Туннели для тестов ─────────────────────────────────────
#
# Боевой TUNNELS меняется при каждом переезде сервера, а логика бота (несколько
# туннелей, закрытый для новых выдач, переключатели между ними) — нет. Поэтому
# тесты гоняются на зафиксированном наборе из двух туннелей, а боевое описание
# проверяется отдельно, через PROD_*. Подмена — на месте, в том же словаре:
# bot.py и тесты держат ссылку именно на него.
import awgctl as _awgctl

PROD_TUNNELS = dict(_awgctl.TUNNELS)
PROD_HOST_NAME = _awgctl.HOST_NAME or "203.0.113.10"
# Встроенный список — только свой локальный сервер; второй (удалённый) сервер
# для тестов — вымышленный, адрес из RFC 5737.
PROD_TUNNELS.setdefault("riga", _awgctl.Tunnel(
    key="riga", container="amnezia-awg2", iface="awg0",
    conf="/opt/amnezia/awg/awg0.conf", tool="awg", port=36747, obfuscated=True,
    vpn_container="amnezia-awg2", vpn_proto="awg",
    title="AmneziaWG 3.1 · порт 36747", server="Рига", flag="🇱🇻",
    host="198.51.100.17", ssh="root@198.51.100.17", moved_at=0,
    vpn_desc="Anganar Riga",
    note="подключается через приложение AmneziaVPN (ссылка vpn:// или "
         "анимированный QR); приложение AmneziaWG эту схему маскировки "
         "пока не понимает",
))

_awgctl.TUNNELS.clear()
_awgctl.TUNNELS.update({
    "awg2": _awgctl.Tunnel(
        key="awg2", container="amnezia-awg2", iface="awg0",
        conf="/opt/amnezia/awg/awg0.conf", tool="awg", port=49778, obfuscated=True,
        vpn_container="amnezia-awg2", vpn_proto="awg",
        title="AmneziaWG 2.0 · порт 49778 (обфускация)", accepts_new=False),
    "awg3": _awgctl.Tunnel(
        key="awg3", container="amnezia-awg3", iface="awg0",
        conf="/opt/amnezia/awg/awg0.conf", tool="awg", port=49900, obfuscated=True,
        vpn_container="amnezia-awg", vpn_proto="awg",
        title="AmneziaWG 3.1 · порт 49900 (только для приложений 3.1)"),
})
_awgctl.HOST_NAME = "203.0.113.55"
_awgctl.HOST_MOVED_AT = 1790453700

# Первый запуск в тестах заполняет servers.json прежним набором из двух серверов.
import servers as _servers  # noqa: E402
_servers.DEFAULTS = dict(PROD_TUNNELS)
