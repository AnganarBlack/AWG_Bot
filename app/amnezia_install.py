# -*- coding: utf-8 -*-
"""Установка AmneziaWG (контейнер amnezia-awg2) на чистый сервер — так же, как
это делает приложение AmneziaVPN.

Всё ниже сверено с amnezia-client (ветка dev, 13.12.2026):
  client/server_scripts/awg/Dockerfile, configure_container.sh, start.sh,
  run_container.sh; client/server_scripts/install_docker.sh, prepare_host.sh,
  build_container.sh; client/core/installers/awgInstaller.cpp
  (generateAwgParameters) и core/utils/constants/protocolConstants.h (defaults).

Порядок как в InstallController::setupContainer: docker → подготовка хоста
(/opt/amnezia/amnezia-awg2, сеть amnezia-dns-net) → docker build из Dockerfile
Amnezia (FROM amneziavpn/amneziawg-go:latest) → docker run с теми же флагами
(--restart always, --privileged, NET_ADMIN, SYS_MODULE, UDP-порт) →
configure_container.sh внутри контейнера (ключи сервера, awg0.conf) → start.sh
(awg-quick up + iptables FORWARD/MASQUERADE) → проверка, что awg0 поднят.

Параметры маскировки — как у приложения сейчас (awgV3 = протокол «3.1»):
Jc 4..6, Jmin 10, Jmax 50, S1..S4 12, H1..H4 1..4, HeaderProtectionKey —
свежий ключ, тайминги Rekey*/Reject*/Keepalive*/MaxHandshake* по умолчанию,
RandomTrailers on, DisableCookies on. Порт — случайный свободный 30000–55000.
Бот уже умеет такие серверы (как Финляндия и Рига, поднятые приложением).

Отличие от приложения одно: ICMP на хосте не закрываем (setup_host_firewall.sh
режет ping), иначе мониторинг доступности из РФ по ping перестанет видеть сервер.
"""
from __future__ import annotations

import base64
import random
import re
import secrets

from awgctl import AwgError

CONTAINER = "amnezia-awg2"
DOCKERFILE_FOLDER = "/opt/amnezia/" + CONTAINER
DNS_NET = "amnezia-dns-net"
SUBNET_IP = "10.8.1.0"            # protocols::wireguard::defaultSubnetAddress
SUBNET_CIDR = "24"                # protocols::wireguard::defaultSubnetCidr
PORT_RANGE = (30000, 55000)
INSTALL_TIMEOUT = 900             # apt + docker build на слабом VPS

# --- client/server_scripts/awg/Dockerfile (дословно) ---
DOCKERFILE = r'''FROM amneziavpn/amneziawg-go:latest

LABEL maintainer="AmneziaVPN"

#Install required packages
RUN apk add --no-cache bash curl dumb-init
RUN apk --update upgrade --no-cache

RUN mkdir -p /opt/amnezia
RUN echo -e "#!/bin/bash\ntail -f /dev/null" > /opt/amnezia/start.sh
RUN chmod a+x /opt/amnezia/start.sh

# Tune network
RUN echo -e " \n\
  fs.file-max = 51200 \n\
  \n\
  net.core.rmem_max = 67108864 \n\
  net.core.wmem_max = 67108864 \n\
  net.core.netdev_max_backlog = 250000 \n\
  net.core.somaxconn = 4096 \n\
  \n\
  net.ipv4.tcp_syncookies = 1 \n\
  net.ipv4.tcp_tw_reuse = 1 \n\
  net.ipv4.tcp_tw_recycle = 0 \n\
  net.ipv4.tcp_fin_timeout = 30 \n\
  net.ipv4.tcp_keepalive_time = 1200 \n\
  net.ipv4.ip_local_port_range = 10000 65000 \n\
  net.ipv4.tcp_max_syn_backlog = 8192 \n\
  net.ipv4.tcp_max_tw_buckets = 5000 \n\
  net.ipv4.tcp_fastopen = 3 \n\
  net.ipv4.tcp_mem = 25600 51200 102400 \n\
  net.ipv4.tcp_rmem = 4096 87380 67108864 \n\
  net.ipv4.tcp_wmem = 4096 65536 67108864 \n\
  net.ipv4.tcp_mtu_probing = 1 \n\
  net.ipv4.tcp_congestion_control = hybla \n\
  # for low-latency network, use cubic instead \n\
  # net.ipv4.tcp_congestion_control = cubic \n\
  " | sed -e 's/^\s\+//g' | tee -a /etc/sysctl.conf && \
  mkdir -p /etc/security && \
  echo -e " \n\
  * soft nofile 51200 \n\
  * hard nofile 51200 \n\
  " | sed -e 's/^\s\+//g' | tee -a /etc/security/limits.conf

ENTRYPOINT [ "dumb-init", "/opt/amnezia/start.sh" ]
CMD [ "" ]
'''

# --- client/server_scripts/awg/configure_container.sh (дословно) ---
CONFIGURE = r'''mkdir -p /opt/amnezia/awg
cd /opt/amnezia/awg
WIREGUARD_SERVER_PRIVATE_KEY=$(awg genkey)
echo $WIREGUARD_SERVER_PRIVATE_KEY > /opt/amnezia/awg/wireguard_server_private_key.key

WIREGUARD_SERVER_PUBLIC_KEY=$(echo $WIREGUARD_SERVER_PRIVATE_KEY | awg pubkey)
echo $WIREGUARD_SERVER_PUBLIC_KEY > /opt/amnezia/awg/wireguard_server_public_key.key

WIREGUARD_PSK=$(awg genpsk)
echo $WIREGUARD_PSK > /opt/amnezia/awg/wireguard_psk.key

cat > /opt/amnezia/awg/awg0.conf <<EOF
[Interface]
PrivateKey = $WIREGUARD_SERVER_PRIVATE_KEY
Address = $AWG_SUBNET_IP/$WIREGUARD_SUBNET_CIDR
ListenPort = $AWG_SERVER_PORT
Jc = $JUNK_PACKET_COUNT
Jmin = $JUNK_PACKET_MIN_SIZE
Jmax = $JUNK_PACKET_MAX_SIZE
S1 = $INIT_PACKET_JUNK_SIZE
S2 = $RESPONSE_PACKET_JUNK_SIZE
S3 = $COOKIE_REPLY_PACKET_JUNK_SIZE
S4 = $TRANSPORT_PACKET_JUNK_SIZE
H1 = $INIT_PACKET_MAGIC_HEADER
H2 = $RESPONSE_PACKET_MAGIC_HEADER
H3 = $UNDERLOAD_PACKET_MAGIC_HEADER
H4 = $TRANSPORT_PACKET_MAGIC_HEADER
HeaderProtectionKey = $HEADER_PROTECTION_KEY
ContentPaddingAddition = $CONTENT_PADDING_ADDITION
RekeyAfterTime = $REKEY_AFTER_TIME
RekeyTimeout = $REKEY_TIMEOUT
RejectAfterTime = $REJECT_AFTER_TIME
KeepaliveTimeout = $KEEPALIVE_TIMEOUT
MaxHandshakeAttempts = $MAX_HANDSHAKE_ATTEMPTS
RandomTrailers = $RANDOM_TRAILERS
DisableCookies = $DISABLE_COOKIES
# I1 = $SPECIAL_JUNK_1
# I2 = $SPECIAL_JUNK_2
# I3 = $SPECIAL_JUNK_3
# I4 = $SPECIAL_JUNK_4
# I5 = $SPECIAL_JUNK_5
EOF

# Every AWG parameter is optional - drop the lines whose value came out empty
sed -i '/^[^=]*= *$/d' /opt/amnezia/awg/awg0.conf
'''
# Своё дополнение: пустой clientsTable (приложение заводит его при первом
# клиенте; бот читает и пишет его сразу) — пустой JSON-массив, формат приложения.
CONFIGURE_EXTRA = r'''
[ -f /opt/amnezia/awg/clientsTable ] || echo '[]' > /opt/amnezia/awg/clientsTable
chmod 600 /opt/amnezia/awg/*.key
echo CONFIGURED
'''

# --- client/server_scripts/awg/start.sh (дословно) ---
START_SH = r'''#!/bin/bash

# This scripts copied from Amnezia client to Docker container to /opt/amnezia and launched every time container starts

echo "Container startup"
#ifconfig eth0:0 $SERVER_IP_ADDRESS netmask 255.255.255.255 up

# kill daemons in case of restart
awg-quick down /opt/amnezia/awg/awg0.conf

# start daemons if configured
if [ -f /opt/amnezia/awg/awg0.conf ]; then (awg-quick up /opt/amnezia/awg/awg0.conf); fi

# Allow traffic on the TUN interface.
iptables -A INPUT -i awg0 -j ACCEPT
iptables -A FORWARD -i awg0 -j ACCEPT
iptables -A OUTPUT -o awg0 -j ACCEPT

# Allow forwarding traffic only from the VPN.
iptables -A FORWARD -i awg0 -o eth0 -s $AWG_SUBNET_IP/$WIREGUARD_SUBNET_CIDR -j ACCEPT
iptables -A FORWARD -i awg0 -o eth1 -s $AWG_SUBNET_IP/$WIREGUARD_SUBNET_CIDR -j ACCEPT

iptables -A FORWARD -m state --state ESTABLISHED,RELATED -j ACCEPT

iptables -t nat -A POSTROUTING -s $AWG_SUBNET_IP/$WIREGUARD_SUBNET_CIDR -o eth0 -j MASQUERADE
iptables -t nat -A POSTROUTING -s $AWG_SUBNET_IP/$WIREGUARD_SUBNET_CIDR -o eth1 -j MASQUERADE

tail -f /dev/null
'''

# install_docker.sh приложения, сжатый до сути: тот же выбор пакета по менеджеру
# (apt → docker.io, dnf/yum/zypper/pacman → docker), отказ на podman-подмене,
# systemctl enable --now docker. Плюс python3 — он нужен обёртке бота.
PKG_DETECT = r'''if command -v apt-get >/dev/null 2>&1; then pm=apt-get; upd="apt-get -yq update"; inst="apt-get -yq install --no-install-recommends"; dpkg_docker=docker.io; export DEBIAN_FRONTEND=noninteractive;
elif command -v dnf >/dev/null 2>&1; then pm=dnf; upd=true; inst="dnf -yq install"; dpkg_docker=docker;
elif command -v yum >/dev/null 2>&1; then pm=yum; upd=true; inst="yum -y -q install"; dpkg_docker=docker;
elif command -v zypper >/dev/null 2>&1; then pm=zypper; upd="zypper -nq refresh"; inst="zypper -nq install"; dpkg_docker=docker;
elif command -v pacman >/dev/null 2>&1; then pm=pacman; upd="pacman -Sy --noconfirm"; inst="pacman -S --noconfirm --noprogressbar --quiet"; dpkg_docker=docker;
else echo "NO_PKG_MANAGER"; exit 3; fi
'''
INSTALL_PYTHON = PKG_DETECT + r'''$upd >/dev/null 2>&1; $inst python3 >/dev/null 2>&1 || $inst python >/dev/null 2>&1
command -v python3 >/dev/null 2>&1 && echo PYTHON_OK || { echo "python3 не установился"; exit 4; }
'''
INSTALL_DOCKER = PKG_DETECT + r'''$upd >/dev/null 2>&1
if [ "$pm" = dnf ] || [ "$pm" = yum ]; then
  if $pm --assumeno install --setopt=tsflags=test docker 2>/dev/null | grep -qi podman; then echo "Container runtime is not supported (podman)"; exit 5; fi
fi
$inst $dpkg_docker >/dev/null 2>&1 || { echo "пакет $dpkg_docker не установился"; exit 6; }
sleep 3; systemctl enable --now docker >/dev/null 2>&1 || service docker start >/dev/null 2>&1
for i in 1 2 3 4 5 6 7 8 9 10; do docker info >/dev/null 2>&1 && break; sleep 3; done
docker info >/dev/null 2>&1 && echo DOCKER_OK || { echo "docker установлен, но не запустился"; exit 7; }
'''


def gen_key(rand=None) -> str:
    """Ключ в формате awg genkey (Curve25519, «прищемлённый»): так приложение
    делает HeaderProtectionKey (WireguardConfigurator::genClientKeys)."""
    b = bytearray(rand(32) if rand else secrets.token_bytes(32))
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return base64.b64encode(bytes(b)).decode("ascii")


def gen_params(port: int, rng: random.Random | None = None, keygen=None) -> dict[str, str]:
    """Значения $ПЕРЕМЕННЫХ скриптов Amnezia (genAwgVars + generateAwgParameters)."""
    rng = rng or random.SystemRandom()
    return {
        "$AWG_SUBNET_IP": SUBNET_IP,
        "$WIREGUARD_SUBNET_CIDR": SUBNET_CIDR,
        "$AWG_SERVER_PORT": str(port),
        "$JUNK_PACKET_COUNT": str(rng.randint(4, 6)),      # QRandomGenerator bounded(4, 7)
        "$JUNK_PACKET_MIN_SIZE": "10",
        "$JUNK_PACKET_MAX_SIZE": "50",
        "$INIT_PACKET_JUNK_SIZE": "12",                    # defaultPadding
        "$RESPONSE_PACKET_JUNK_SIZE": "12",
        "$COOKIE_REPLY_PACKET_JUNK_SIZE": "12",
        "$TRANSPORT_PACKET_JUNK_SIZE": "12",
        "$INIT_PACKET_MAGIC_HEADER": "1",
        "$RESPONSE_PACKET_MAGIC_HEADER": "2",
        "$UNDERLOAD_PACKET_MAGIC_HEADER": "3",
        "$TRANSPORT_PACKET_MAGIC_HEADER": "4",
        "$SPECIAL_JUNK_1": "", "$SPECIAL_JUNK_2": "", "$SPECIAL_JUNK_3": "",
        "$SPECIAL_JUNK_4": "", "$SPECIAL_JUNK_5": "",
        "$HEADER_PROTECTION_KEY": (keygen or gen_key)(),
        "$CONTENT_PADDING_ADDITION": "",
        "$REKEY_AFTER_TIME": "100-120",
        "$REKEY_TIMEOUT": "3-7",
        "$REJECT_AFTER_TIME": "150-180",
        "$KEEPALIVE_TIMEOUT": "5-15",
        "$MAX_HANDSHAKE_ATTEMPTS": "15-20",
        "$RANDOM_TRAILERS": "on",
        "$DISABLE_COOKIES": "on",
        "$CONTAINER_NAME": CONTAINER,
        "$DOCKERFILE_FOLDER": DOCKERFILE_FOLDER,
    }


def replace_vars(script: str, values: dict[str, str]) -> str:
    """Как SshSession::replaceVars: текстовая подстановка; длинные имена — первыми,
    чтобы $SPECIAL_JUNK_1 не задел ничего лишнего."""
    for k in sorted(values, key=len, reverse=True):
        script = script.replace(k, values[k])
    return script


def used_udp_ports(text: str) -> set[int]:
    """Порты из «ss -Hlun» / «netstat -lun»."""
    out = set()
    for m in re.finditer(r"[:.](\d{1,5})\s", text or ""):
        p = int(m.group(1))
        if 0 < p < 65536:
            out.add(p)
    return out


def pick_port(used: set[int], rng: random.Random | None = None) -> int:
    rng = rng or random.SystemRandom()
    lo, hi = PORT_RANGE
    for _ in range(200):
        p = rng.randint(lo, hi)
        if p not in used:
            return p
    raise AwgError("Не нашёл свободный UDP-порт в %d–%d" % PORT_RANGE)


def _run(conn, cmd: str, what: str, stdin: str | None = None, timeout: int = 120) -> str:
    out, err, rc = conn.run(cmd, stdin=stdin, timeout=timeout)
    if rc != 0:
        tail = (err.strip() or out.strip() or "rc=%d" % rc).splitlines()[-3:]
        raise AwgError("%s: %s" % (what, " / ".join(tail)[:300]))
    return out


def probe(conn) -> dict:
    """Что уже есть на сервере. Ничего не меняет."""
    out, _, _ = conn.run(
        "echo uid=$(id -u); "
        "command -v docker >/dev/null 2>&1 && echo docker=1 || echo docker=0; "
        "command -v python3 >/dev/null 2>&1 && echo python3=1 || echo python3=0; "
        "if docker info >/dev/null 2>&1; then echo daemon=1; "
        "st=$(docker inspect -f '{{.State.Running}}' %s 2>/dev/null) && echo container=$st "
        "|| echo container=absent; else echo daemon=0; fi" % CONTAINER, timeout=60)
    d = dict(ln.split("=", 1) for ln in out.split() if "=" in ln)
    return {"root": d.get("uid") == "0", "docker": d.get("docker") == "1",
            "python3": d.get("python3") == "1", "daemon": d.get("daemon") == "1",
            "container": d.get("container", "unknown")}


def install(conn, say=None, undo: list | None = None, rng: random.Random | None = None,
            keygen=None, changes: dict | None = None) -> dict:
    """Довести сервер до работающего amnezia-awg2. Уже стоящее не трогает:
    есть контейнер — только python3/docker, если их нет. Возвращает
    {"port", "created", "docker_installed", "python_installed"}.

    undo (список команд отката add_server) пополняется «docker rm -f» только
    для контейнера, созданного здесь же."""
    say = say or (lambda s: None)
    undo = undo if undo is not None else []
    changes = changes if changes is not None else {}

    def mark(untracked: bool):
        # untracked: пакеты, каталоги, сеть и образ при откате не удаляются
        changes["started"] = True
        if untracked:
            changes["untracked"] = True

    st = probe(conn)
    if not st["root"]:
        raise AwgError("Установка нужна под root: войди как root@сервер")
    res = {"port": 0, "created": False, "docker_installed": False, "python_installed": False}
    if not st["python3"]:
        say("Ставлю python3…")
        mark(True)
        _run(conn, "sh -s", "Установка python3", stdin=INSTALL_PYTHON, timeout=INSTALL_TIMEOUT)
        res["python_installed"] = True
    if not st["docker"] or not st["daemon"]:
        say("Ставлю Docker (пару минут)…")
        mark(True)
        _run(conn, "sh -s", "Установка Docker", stdin=INSTALL_DOCKER, timeout=INSTALL_TIMEOUT)
        res["docker_installed"] = not st["docker"]
        st = probe(conn)
        if not st["daemon"]:
            raise AwgError("Docker не отвечает после установки")
    if st["container"] != "absent":
        return res                                        # контейнер есть — его не трогаем

    mark(True)
    say("Готовлю хост (/opt/amnezia, сеть %s)…" % DNS_NET)
    _run(conn, "mkdir -p %s && (docker network ls --format '{{.Name}}' | grep -qx %s || "
               "docker network create --driver bridge --subnet=172.29.172.0/24 "
               "--opt com.docker.network.bridge.name=amn0 %s)" % (DOCKERFILE_FOLDER, DNS_NET, DNS_NET),
         "Подготовка хоста")
    _run(conn, "cat > %s/Dockerfile" % DOCKERFILE_FOLDER, "Запись Dockerfile", stdin=DOCKERFILE)

    say("Собираю образ %s из Dockerfile Amnezia (amneziavpn/amneziawg-go), пару минут…" % CONTAINER)
    _run(conn, "docker build --no-cache --pull -t %s %s" % (CONTAINER, DOCKERFILE_FOLDER),
         "Сборка образа", timeout=INSTALL_TIMEOUT)

    out, _, _ = conn.run("ss -Hlun 2>/dev/null || netstat -lun 2>/dev/null", timeout=30)
    port = pick_port(used_udp_ports(out), rng)
    values = gen_params(port, rng, keygen)

    say("Запускаю контейнер, UDP-порт %d…" % port)
    _run(conn, "docker run -d --log-driver none --restart always --privileged "
               "--cap-add=NET_ADMIN --cap-add=SYS_MODULE -p %d:%d/udp -v /lib/modules:/lib/modules "
               "--sysctl=\"net.ipv4.conf.all.src_valid_mark=1\" --name %s %s"
               % (port, port, CONTAINER, CONTAINER), "Запуск контейнера")
    undo.append("docker rm -f %s" % CONTAINER)
    mark(True)      # сам контейнер откатывается, но образ, каталог и сеть остаются
    res["created"] = True
    conn.run("docker network connect %s %s" % (DNS_NET, CONTAINER), timeout=60)

    say("Генерирую ключи сервера и awg0.conf…")
    out = _run(conn, "docker exec -i %s bash -s" % CONTAINER, "Настройка контейнера",
               stdin=replace_vars(CONFIGURE, values) + CONFIGURE_EXTRA)
    if "CONFIGURED" not in out:
        raise AwgError("Настройка контейнера не завершилась")
    _run(conn, "docker exec -i %s sh -c 'cat > /opt/amnezia/start.sh && chmod a+x /opt/amnezia/start.sh'"
         % CONTAINER, "Запись start.sh", stdin=replace_vars(START_SH, values))
    _run(conn, "docker exec -d %s sh -c \"chmod a+x /opt/amnezia/start.sh && /opt/amnezia/start.sh\""
         % CONTAINER, "Старт awg0")
    conn.run("sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1", timeout=30)

    say("Проверяю, что AmneziaWG поднялся…")
    out = _run(conn, "for i in $(seq 1 15); do p=$(docker exec %s awg show awg0 listen-port 2>/dev/null) "
                     "&& [ -n \"$p\" ] && echo LISTEN=$p && exit 0; sleep 2; done; exit 1" % CONTAINER,
               "Интерфейс awg0 не поднялся", timeout=90)
    m = re.search(r"LISTEN=(\d+)", out)
    if not m or int(m.group(1)) != port:
        raise AwgError("awg0 слушает не тот порт (%s вместо %d)" % (m.group(1) if m else "?", port))
    res["port"] = port
    return res
