# -*- coding: utf-8 -*-
"""Ядро управления пирами Amnezia на сервере anganar.

Работает на основном сервере (Финляндия), в свои контейнеры ходит через
`docker exec`, в контейнеры других серверов (Рига) — по SSH с отдельным ключом,
которому на той стороне разрешён только узкий набор операций
(/usr/local/bin/awgbot-remote).
Без зависимостей от Telegram — можно дёргать из CLI и тестировать отдельно.

Главный принцип: НИКОГДА не перезапускать интерфейс. Добавление — `awg addconf`,
удаление — `awg set <if> peer <key> remove`. Файл конфига правится атомарно и
всегда после этого сверяется с рантаймом.
"""
from __future__ import annotations

import base64
import datetime
import fcntl
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import time
from zoneinfo import ZoneInfo
import zlib
import monitor
from dataclasses import dataclass, field

BASE = os.environ.get("AWGBOT_BASE", "/opt/awgbot")
BACKUP_DIR = os.path.join(BASE, "backups")
LOCK_PATH = os.path.join(BASE, "lock")
AUDIT_PATH = os.path.join(BASE, "audit.log")
# Когда каждого пира видели в последний раз: {туннель: {pubkey: unixtime}}.
# Своё хранилище нужно, потому что `awg show` держит время рукопожатия в памяти
# демона: перезапуск контейнера обнуляет его всем сразу, и без этого файла все
# пиры выглядят как «ни разу не выходил на связь». Файл намеренно отдельный от
# state.json — потеряется, поведение просто откатится к чтению одного рантайма.
LASTSEEN_PATH = os.path.join(BASE, "lastseen.json")
# Отключённые конфиги: {туннель: {pubkey: {ip, name, psk, at}}}. В WireGuard нет
# «выключенного» пира — он либо есть на сервере, либо нет, — поэтому отключение
# снимает пира с туннеля, а всё нужное для возврата держит здесь. Главное, ради
# чего файл существует: адрес остаётся занятым, иначе он уедет следующему
# клиенту и включить конфиг обратно будет уже некуда.
DISABLED_PATH = os.path.join(BASE, "disabled.json")

# Публичный адрес локального сервера: Endpoint в выдаваемых конфигах этого хоста.
# В код адрес не зашит: AWGBOT_HOST — то, что видит клиент; если не задан, servers.py
# подставляет сюда свой определённый публичный адрес (self_ip).
# AWGBOT_MAIN_IP — исходящий адрес бота (from= в authorized_keys удалённых
# серверов), если он отличается от AWGBOT_HOST.
HOST_NAME = os.environ.get("AWGBOT_HOST") or ""
MAIN_IP = os.environ.get("AWGBOT_MAIN_IP") or HOST_NAME
# Момент переезда (26.09.2026 20:15 UTC). Старый адрес мёртв, поэтому рукопожатие
# позже этой отметки возможно только по конфигу с новым Endpoint — так бот
# отличает перешедших от тех, кому свежий конфиг ещё надо переслать.
HOST_MOVED_AT = 1792044000   # 15.10.2026 06:00 UTC
DNS1 = "1.1.1.1"
DNS2 = "1.0.0.1"

# Адреса, которые бот не выдаёт никогда: .0 — сеть/адрес интерфейса, .1 — админ
# Amnezia, .255 — broadcast. Диапазон выдачи 10.8.1.2 .. 10.8.1.254.
RESERVED_LAST_OCTETS = {0, 1, 255}


class AwgError(Exception):
    pass


class AwgLocalError(AwgError):
    """Не отработала проверка на стороне самого бота (нет процессов, ssh/docker не
    запустились) — это не значит, что удалённый сервер или контейнер недоступен."""


# локальные причины отказа: процесс не создаётся, а не «сервер не отвечает»
_LOCAL_RES = re.compile(r"resource temporarily unavailable|cannot fork|unable to fork|"
                        r"fork failed|cannot allocate memory|too many open files|"
                        r"pthread_create failed", re.I)


def short_err(text: str, limit: int = 300) -> str:
    """Текст ошибки для сообщения: короткий вывод — как есть, длинный (стек, дамп
    регистров упавшего клиента) — первая осмысленная строка. Иначе Telegram
    отвечает «message is too long»."""
    text = (text or "").strip()
    if len(text) <= limit and text.count("\n") < 5:
        return text
    return monitor.first_error_line(text, limit) or text[:limit]


# --------------------------------------------------------------------------
# описание туннелей
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Tunnel:
    key: str              # короткий идентификатор для кнопок и state
    container: str        # имя docker-контейнера
    iface: str            # awg0 / wg0
    conf: str             # путь к конфигу внутри контейнера
    tool: str             # awg / wg
    port: int
    obfuscated: bool      # AWG 2.0 с обфускацией или чистый WireGuard
    vpn_container: str    # значение containers[].container в формате AmneziaVPN
    vpn_proto: str        # ключ протокола внутри контейнера
    title: str
    # Принимает ли туннель новые конфиги. Закрытый остаётся под полным
    # управлением — список, карточка, выдача файлов, срок, отключение, удаление;
    # нельзя только завести на нём нового клиента.
    accepts_new: bool = True
    # Сервер, на котором живёт туннель. Пустые host/server — основной сервер:
    # Endpoint берётся из HOST_NAME, подпись без названия сервера.
    server: str = ""      # название для людей: «Финляндия», «Рига»
    flag: str = ""        # эмодзи перед названием
    host: str = ""        # публичный адрес для Endpoint (пусто — HOST_NAME)
    ssh: str = ""         # user@host для удалённого сервера; пусто — локальный docker
    ssh_port: int = 22
    # Момент, после которого рукопожатие значит «у человека свежий конфиг»
    # (переезд сервера). None — общий HOST_MOVED_AT, 0 — переездов не было.
    moved_at: int | None = None
    vpn_desc: str = ""    # description в vpn:// (имя сервера в приложении AmneziaVPN)
    note: str = ""        # пояснение при выборе сервера для нового конфига
    # known_hosts этого сервера (имя файла в SSH_DIR); пусто — общий known_hosts
    known_hosts: str = ""


TUNNELS = {
    # С 15.10.2026 туннель один. Контейнер поднят приложением AmneziaVPN на
    # новом сервере и уже на протоколе 3.1 (RandomTrailers, HeaderProtectionKey,
    # настраиваемые тайминги). Ключ "awg2" оставлен прежним, чтобы не трогать
    # callback'и бота; к старому туннелю 2.0 на порту 49778 отношения не имеет.
    "awg2": Tunnel(
        key="awg2",
        container="amnezia-awg2",
        iface="awg0",
        conf="/opt/amnezia/awg/awg0.conf",
        tool="awg",
        port=46102,
        obfuscated=True,
        vpn_container="amnezia-awg2",
        vpn_proto="awg",
        title="AmneziaWG 3.1 · порт 46102",
        server="Финляндия",
        flag="🇫🇮",
    ),
}
# port/title — запасной вариант, если живой awg0.conf ещё не прочитан.
# Выдаваемые конфиги и подписи берут ListenPort через listen_port()/tunnel_title().
# Туннель «чистый WireGuard» (контейнер amnezia-awg, порт 49849) убран 07.09.2026:
# клиентов на нём не осталось, выдавать его больше некуда. Поддержка
# необфусцированного туннеля в коде сохранена — поля `obfuscated`/`vpn_proto`
# работают, — так что вернуть такой туннель можно одной записью в TUNNELS.

# Встроенное описание — им servers.py заполняет /data/servers.json при первом
# запуске; дальше список серверов живёт в файле и правится из меню бота.
# Здесь только свой (локальный) сервер бота, без адреса: адрес определяется сам
# (servers.ensure_self_ip) или задаётся AWGBOT_HOST. Остальные серверы владелец
# добавляет из меню — личных адресов в коде нет.
BUILTIN_TUNNELS = dict(TUNNELS)

# Сервер «по умолчанию»: на нём создаются новые конфиги, на него ведут кнопки
# главного меню. Ставит servers.py (хранится в servers.json). Пока не задан или
# сервера уже нет — первый из списка.
DEFAULT_KEY = ""


def default_key() -> str:
    if DEFAULT_KEY in TUNNELS:
        return DEFAULT_KEY
    return next(iter(TUNNELS), "")

CLIENTS_TABLE = "/opt/amnezia/awg/clientsTable"

# Ключ и known_hosts для удалённых серверов — в смонтированном data/, не в образе.
SSH_DIR = os.path.join(BASE, "ssh")
SSH_KEY = os.path.join(SSH_DIR, "id_ed25519")
SSH_KNOWN_HOSTS = os.path.join(SSH_DIR, "known_hosts")
SSH_TIMEOUT = 40          # на одну операцию целиком
SSH_DOWN_TTL = 60         # после обрыва связи столько секунд не стучимся заново
_HOST_DOWN: dict[str, tuple[float, str]] = {}


def host_of(t: "Tunnel") -> str:
    """Публичный адрес сервера туннеля — Endpoint в выдаваемых конфигах."""
    return t.host or HOST_NAME


def server_label(t: "Tunnel") -> str:
    """«🇫🇮 Финляндия» — или пусто, если у туннеля сервер не подписан."""
    return ("%s %s" % (t.flag, t.server)).strip() if t.server else ""


def moved_at_of(t: "Tunnel | None") -> int:
    if t is None or t.moved_at is None:
        return HOST_MOVED_AT
    return t.moved_at


def is_remote(t: "Tunnel") -> bool:
    return bool(t.ssh)


def same_server(a: "Tunnel", b: "Tunnel") -> bool:
    return (a.ssh, a.ssh_port) == (b.ssh, b.ssh_port)


def server_tunnels(tkey: str) -> list[str]:
    """Туннели того же сервера, что и tkey (включая его самого)."""
    t = TUNNELS[tkey]
    return [k for k, o in TUNNELS.items() if same_server(o, t)]
SRV_PUB = "/opt/amnezia/awg/wireguard_server_public_key.key"
SRV_PSK = "/opt/amnezia/awg/wireguard_psk.key"


# --------------------------------------------------------------------------
# примитивы
# --------------------------------------------------------------------------

def audit(msg: str) -> None:
    line = "%s  %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg)
    with open(AUDIT_PATH, "a", encoding="utf-8") as f:
        f.write(line)


class Lock:
    """Файловая блокировка: две операции не пересекаются никогда."""

    def __init__(self, timeout: int = 60):
        self.timeout = timeout
        self.fh = None

    def __enter__(self):
        os.makedirs(BASE, exist_ok=True)
        self.fh = open(LOCK_PATH, "w")
        deadline = time.time() + self.timeout
        while True:
            try:
                fcntl.flock(self.fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self
            except OSError:
                if time.time() > deadline:
                    self.fh.close()
                    raise AwgError("Занято другой операцией, попробуй через минуту")
                time.sleep(0.3)

    def __exit__(self, *a):
        try:
            fcntl.flock(self.fh, fcntl.LOCK_UN)
        finally:
            self.fh.close()


def dexec(container: str, cmd: str, stdin: str | None = None, check: bool = True):
    """Выполнить sh-команду внутри контейнера."""
    argv = ["docker", "exec"]
    if stdin is not None:
        argv.append("-i")
    argv += [container, "sh", "-c", cmd]
    p = subprocess.run(
        argv,
        input=(stdin.encode("utf-8") if stdin is not None else None),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=60,
    )
    out = p.stdout.decode("utf-8", "replace")
    err = p.stderr.decode("utf-8", "replace")
    if check and p.returncode != 0:
        raise AwgError("docker exec %s: rc=%d %s" % (container, p.returncode,
                                                     short_err(err.strip() or out.strip())))
    return out, err, p.returncode


def _ssh_argv(t: Tunnel, mux: bool = True) -> list[str]:
    ctl = (["-o", "ControlMaster=auto",
            "-o", "ControlPath=/tmp/awgbot-ssh-%C",
            "-o", "ControlPersist=60"] if mux else
           ["-o", "ControlMaster=no", "-o", "ControlPath=none"])
    return [
        "ssh", "-F", "/dev/null",
        "-i", SSH_KEY, "-o", "IdentitiesOnly=yes",
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "UserKnownHostsFile=%s" % (os.path.join(SSH_DIR, t.known_hosts)
                                         if t.known_hosts else SSH_KNOWN_HOSTS),
        "-o", "ConnectTimeout=8",
        "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=3",
        # одно TCP-соединение на серию команд: снимок туннеля — это три вызова
    ] + ctl + [
        "-o", "LogLevel=ERROR",
        "-p", str(t.ssh_port), t.ssh,
    ]


def server_unavailable(t: Tunnel) -> str:
    """Причина, если сервер туннеля недавно не ответил, иначе пусто."""
    rec = _HOST_DOWN.get(t.ssh)
    if rec and time.time() - rec[0] < SSH_DOWN_TTL:
        return rec[1]
    return ""


def rexec(t: Tunnel, op: str, stdin: str | None = None, check: bool = True,
          timeout: int | None = None):
    """Операция на удалённом сервере через SSH.

    На той стороне ключ привязан к /usr/local/bin/awgbot-remote: он сверяет
    команду со списком разрешённых и только тогда выполняет её в контейнере.
    `op` — «exec <sh-команда>» или «inspect».
    """
    down = server_unavailable(t)
    if down:
        raise AwgError("Сервер %s недоступен: %s" % (t.server or t.ssh, down))

    def _run(mux: bool):
        return subprocess.run(
            _ssh_argv(t, mux) + [op],
            input=(stdin.encode("utf-8") if stdin is not None else None),
            stdin=(subprocess.DEVNULL if stdin is None else None),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=timeout or SSH_TIMEOUT,
        )

    try:
        p = _run(True)
        if p.returncode == 255 and b"control master" in p.stderr.lower():
            # не поднялось общее соединение (ControlMaster) — это ещё не «сервер лежит»:
            # пробуем один раз напрямую, без мультиплексирования
            p = _run(False)
    except subprocess.TimeoutExpired:
        _HOST_DOWN[t.ssh] = (time.time(), "нет ответа за %d с" % (timeout or SSH_TIMEOUT))
        raise AwgError("Сервер %s не ответил за %d с" % (t.server or t.ssh, timeout or SSH_TIMEOUT))
    except OSError as e:
        # ssh не запустился у самого бота (нет процессов, память) — сервер тут ни при чём
        raise AwgLocalError("ssh не запускается: %s" % e)
    out = p.stdout.decode("utf-8", "replace")
    err = p.stderr.decode("utf-8", "replace")
    if p.returncode == 255:
        # 255 — ошибка самого ssh (нет связи, ключ, host key), а не команды
        reason = (monitor.first_error_line(err) or "ssh rc=255")[:200]
        if _LOCAL_RES.search(err):
            raise AwgLocalError("ssh не отработал на стороне бота: %s" % reason)
        _HOST_DOWN[t.ssh] = (time.time(), reason)
        raise AwgError("Сервер %s недоступен: %s" % (t.server or t.ssh, reason))
    _HOST_DOWN.pop(t.ssh, None)
    if check and p.returncode != 0:
        raise AwgError("%s %s: rc=%d %s" % (t.server or t.ssh, t.container, p.returncode,
                                            short_err(err.strip() or out.strip())))
    return out, err, p.returncode


HELPER_NAME = "awgbot-uninstall-helper"
LOCAL_WRAPPER_OPS = ("uninstall-amnezia", "uninstall-amnezia-plan")


def _self_image() -> str:
    """Образ, из которого запущен сам бот: из него же поднимаем одноразового помощника."""
    try:
        p = subprocess.run(["docker", "inspect", "-f", "{{.Config.Image}}", socket.gethostname()],
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           timeout=15)
        img = p.stdout.decode("utf-8", "replace").strip()
        if p.returncode == 0 and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/@-]{0,200}", img):
            return img
    except (OSError, subprocess.TimeoutExpired):
        pass
    return "awgbot"


def local_wrapper_run(op: str, timeout: int = 240):
    """Операция обёртки на ЭТОМ сервере. Бот сидит в контейнере и каталогов хоста
    (/opt/amnezia) не видит, поэтому обёртка из образа бота запускается в
    одноразовом контейнере (--rm) с сокетом docker и этим каталогом хоста. Сам
    контейнер бота, его образ и всё остальное на хосте не затрагиваются.
    Возвращает (stdout, stderr, rc)."""
    if op not in LOCAL_WRAPPER_OPS:
        raise AwgError("Операция не разрешена: %s" % op)
    image = _self_image()
    base = ["docker", "run", "--rm", "--name", HELPER_NAME,
            "-e", "SSH_ORIGINAL_COMMAND=" + op, "-e", "AWGBOT_IGNORE_CONTAINERS=" + HELPER_NAME,
            "-v", "/var/run/docker.sock:/var/run/docker.sock"]
    tail = ["--entrypoint", "python3", image, "/app/remote/awgbot-remote"]
    mount = ["--mount", "type=bind,source=/opt/amnezia,target=/opt/amnezia"]
    for extra in (mount, []):          # --mount, в отличие от -v, не создаёт каталог на хосте
        try:
            p = subprocess.run(base + extra + tail, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise AwgError("Локальная операция не уложилась в %d с" % timeout)
        except OSError as e:
            raise AwgError("docker не запускается: %s" % e)
        out, err = p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")
        if extra and p.returncode == 125 and re.search(r"does not exist|no such file", err, re.I):
            continue
        return out, err, p.returncode
    return out, err, p.returncode


def texec(t: Tunnel, cmd: str, stdin: str | None = None, check: bool = True):
    """sh-команда в контейнере туннеля — локально или на удалённом сервере."""
    if is_remote(t):
        return rexec(t, "exec " + cmd, stdin=stdin, check=check)
    return dexec(t.container, cmd, stdin=stdin, check=check)


def remote_run(t: Tunnel, argv: list[str]):
    """Раннер для monitor.probe_local на удалённом сервере: принимает те же
    argv, что и локальный (`docker inspect <c>`, `docker exec <c> awg show <if>`),
    исключений наружу не бросает. Недоступный сервер помечается в stderr
    маркером SERVER_UNREACHABLE — монитор показывает его отдельной аварией."""
    try:
        if argv[:2] == ["docker", "inspect"]:
            return rexec(t, "inspect", check=False)
        if argv[:2] == ["docker", "exec"] and len(argv) > 3:
            return rexec(t, "exec " + " ".join(argv[3:]), check=False)
        return "", "unsupported argv", 2
    except AwgLocalError as e:
        return "", "CHECK_FAILED %s" % e, 255
    except AwgError as e:
        return "", "SERVER_UNREACHABLE %s" % e, 255


def read_file(t: Tunnel, path: str) -> str:
    out, _, _ = texec(t, "cat %s" % path)
    return out


def write_file_atomic(t: Tunnel, path: str, content: str) -> None:
    """Записать файл внутри контейнера атомарно, сохранив права и владельца."""
    mode, _, _ = texec(t, "stat -c %%a %s" % path)
    owner, _, _ = texec(t, "stat -c %%u:%%g %s" % path)
    mode = mode.strip() or "600"
    owner = owner.strip() or "0:0"
    tmp = "/tmp/.awgbot.%d" % int(time.time() * 1000)
    script = (
        "cat > {tmp} && chmod {mode} {tmp} && chown {owner} {tmp} && mv {tmp} {dst}"
    ).format(tmp=tmp, mode=mode, owner=owner, dst=path)
    texec(t, script, stdin=content)


# --------------------------------------------------------------------------
# разбор конфига
# --------------------------------------------------------------------------

@dataclass
class Peer:
    pubkey: str
    psk: str = ""
    allowed: str = ""
    raw: str = ""

    @property
    def ip(self) -> str:
        return self.allowed.split("/")[0].strip() if self.allowed else ""


@dataclass
class ServerConf:
    interface_lines: list[str] = field(default_factory=list)
    params: dict[str, str] = field(default_factory=dict)   # Jc, S1, H1, I1 ...
    peers: list[Peer] = field(default_factory=list)
    text: str = ""


def parse_conf(text: str) -> ServerConf:
    sc = ServerConf(text=text)
    blocks = re.split(r"(?m)^[ \t]*\[(Interface|Peer)\][ \t]*$", text)
    # blocks: ['', 'Interface', '<тело>', 'Peer', '<тело>', ...]
    i = 1
    while i < len(blocks) - 1:
        kind, body = blocks[i], blocks[i + 1]
        if kind == "Interface":
            sc.interface_lines = body.strip("\n").split("\n")
            for ln in sc.interface_lines:
                s = ln.strip()
                # серверные I1..I5 лежат закомментированными — они нужны клиенту
                m = re.match(r"^#?\s*([A-Za-z][A-Za-z0-9_]*)\s*=\s*(.*)$", s)
                if m:
                    sc.params[m.group(1)] = m.group(2).strip()
        else:
            p = Peer(pubkey="", raw="[Peer]\n" + body.strip("\n") + "\n")
            for ln in body.split("\n"):
                m = re.match(r"^\s*([A-Za-z]+)\s*=\s*(.+?)\s*$", ln)
                if not m:
                    continue
                k, v = m.group(1), m.group(2)
                if k == "PublicKey":
                    p.pubkey = v
                elif k == "PresharedKey":
                    p.psk = v
                elif k == "AllowedIPs":
                    p.allowed = v
            if p.pubkey:
                sc.peers.append(p)
        i += 2
    return sc


def peer_block(pubkey: str, psk: str, ip: str) -> str:
    lines = ["[Peer]", "PublicKey = %s" % pubkey]
    if psk:
        lines.append("PresharedKey = %s" % psk)
    lines.append("AllowedIPs = %s/32" % ip)
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# состояние туннеля из трёх источников
# --------------------------------------------------------------------------

def runtime_peers(t: Tunnel) -> dict[str, dict]:
    """`awg show <if> dump` → {pubkey: {...}}. Первая строка — интерфейс."""
    out, _, _ = texec(t, "%s show %s dump" % (t.tool, t.iface))
    res = {}
    for n, line in enumerate(out.strip().split("\n")):
        if n == 0 or not line.strip():
            continue
        f = line.split("\t")
        if len(f) < 8:
            continue
        res[f[0]] = {
            "psk": f[1],
            "endpoint": f[2],
            "allowed": f[3],
            "handshake": int(f[4] or 0),
            "rx": int(f[5] or 0),
            "tx": int(f[6] or 0),
            "keepalive": f[7],
        }
    return res


def clients_table(t: Tunnel) -> list[dict]:
    raw = read_file(t, CLIENTS_TABLE).strip()
    if not raw:
        return []
    try:
        return json.loads(raw)
    except json.JSONDecodeError as e:
        raise AwgError("clientsTable контейнера %s не читается как JSON: %s" % (t.container, e))


def table_name_map(table: list[dict]) -> dict[str, str]:
    return {e.get("clientId", ""): (e.get("userData") or {}).get("clientName", "") for e in table}


@dataclass
class Snapshot:
    conf: ServerConf
    runtime: dict[str, dict]
    table: list[dict]

    @property
    def file_keys(self) -> set[str]:
        return {p.pubkey for p in self.conf.peers}

    @property
    def runtime_keys(self) -> set[str]:
        return set(self.runtime)

    @property
    def table_keys(self) -> set[str]:
        return {e.get("clientId", "") for e in self.table}


def snapshot(t: Tunnel) -> Snapshot:
    return Snapshot(
        conf=parse_conf(read_file(t, t.conf)),
        runtime=runtime_peers(t),
        table=clients_table(t),
    )


def used_ips(all_tunnels: bool = True, tkey: str | None = None) -> set[str]:
    """Занятые адреса. По умолчанию — по всем туннелям сразу: подсеть общая,
    и пересечение адресов между ними только путает людей. С tkey — только по
    туннелям того же сервера: у разных серверов сети независимые, а недоступный
    второй сервер не должен мешать выдаче на первом."""
    ips: set[str] = set()
    if tkey is not None:
        keys = server_tunnels(tkey)
    else:
        keys = list(TUNNELS) if all_tunnels else []
    for k in keys:
        t = TUNNELS[k]
        try:
            snap = snapshot(t)
        except AwgError:
            continue
        for p in snap.conf.peers:
            if p.ip:
                ips.add(p.ip)
        for info in snap.runtime.values():
            for a in info["allowed"].split(","):
                a = a.strip().split("/")[0]
                if a:
                    ips.add(a)
        for e in snap.table:
            ud = e.get("userData") or {}
            a = ud.get("allowedIps") or ud.get("allowed_ips") or ""   # у приложений 3.x — второе
            a = a.split("/")[0].strip()
            if a:
                ips.add(a)
        # архив /tmp/*.tmp — когда-либо заведённые клиенты; их адреса не переиспользуем,
        # чтобы старый отозванный конфиг не «ожил» под чужим именем
        out, _, rc = texec(t, "cat /tmp/*.tmp 2>/dev/null || true", check=False)
        for m in re.finditer(r"AllowedIPs\s*=\s*([0-9.]+)", out):
            ips.add(m.group(1))
        # отключённых на туннеле нет ни в одном из источников выше, но их адреса
        # держим занятыми — иначе включить конфиг обратно будет уже некуда
        for rec in disabled_of(k).values():
            if rec.get("ip"):
                ips.add(rec["ip"])
    return ips


def next_free_ip(tkey: str | None = None) -> str:
    used = used_ips(tkey=tkey) if tkey is not None else used_ips()
    for last in range(2, 255):
        if last in RESERVED_LAST_OCTETS:
            continue
        ip = "10.8.1.%d" % last
        if ip not in used:
            return ip
    raise AwgError("Свободных адресов в 10.8.1.0/24 не осталось")


# --------------------------------------------------------------------------
# бэкапы
# --------------------------------------------------------------------------

def make_backup(tag: str, tkey: str | None = None) -> str:
    """Снимок конфигов и clientsTable туннелей. Без tkey — всех, с tkey — только
    сервера, который сейчас правится (второй сервер может быть недоступен)."""
    ts = time.strftime("%Y%m%d-%H%M%S")
    path = os.path.join(BACKUP_DIR, "%s_%s" % (ts, tag))
    os.makedirs(path, exist_ok=True)
    keys = server_tunnels(tkey) if tkey is not None else list(TUNNELS)
    for k in keys:
        t = TUNNELS[k]
        try:
            with open(os.path.join(path, "%s.conf" % k), "w", encoding="utf-8") as f:
                f.write(read_file(t, t.conf))
            with open(os.path.join(path, "%s.clientsTable" % k), "w", encoding="utf-8") as f:
                f.write(read_file(t, CLIENTS_TABLE))
            out, _, _ = texec(t, "%s show %s dump" % (t.tool, t.iface))
            with open(os.path.join(path, "%s.runtime" % k), "w", encoding="utf-8") as f:
                f.write(out)
        except AwgError as e:
            with open(os.path.join(path, "%s.ERROR" % k), "w", encoding="utf-8") as f:
                f.write(str(e))
    prune_backups()
    return path


def prune_backups(keep: int = 60) -> None:
    if not os.path.isdir(BACKUP_DIR):
        return
    items = sorted(os.listdir(BACKUP_DIR))
    for old in items[:-keep]:
        shutil.rmtree(os.path.join(BACKUP_DIR, old), ignore_errors=True)


def list_backups() -> list[str]:
    if not os.path.isdir(BACKUP_DIR):
        return []
    return sorted(os.listdir(BACKUP_DIR), reverse=True)


# --------------------------------------------------------------------------
# добавление и удаление пира
# --------------------------------------------------------------------------

def gen_keypair(t: Tunnel) -> tuple[str, str]:
    priv, _, _ = texec(t, "%s genkey" % t.tool)
    priv = priv.strip()
    pub, _, _ = texec(t, "echo '%s' | %s pubkey" % (priv, t.tool))
    return priv, pub.strip()


def server_keys(t: Tunnel) -> tuple[str, str]:
    pub = read_file(t, SRV_PUB).strip()
    psk = read_file(t, SRV_PSK).strip()
    return pub, psk


def _assert_untouched(before: Snapshot, after: Snapshot, allow_added: set[str],
                      allow_removed: set[str]) -> None:
    """Ни один посторонний пир не должен пострадать."""
    lost_file = before.file_keys - after.file_keys - allow_removed
    lost_rt = before.runtime_keys - after.runtime_keys - allow_removed
    if lost_file or lost_rt:
        raise AwgError(
            "ЦЕЛОСТНОСТЬ НАРУШЕНА: пропали чужие пиры (файл: %d, рантайм: %d)"
            % (len(lost_file), len(lost_rt))
        )
    extra = (after.file_keys - before.file_keys) - allow_added
    if extra:
        raise AwgError("ЦЕЛОСТНОСТЬ НАРУШЕНА: в файле появились лишние пиры: %d" % len(extra))


def _put_peer(t: Tunnel, before: Snapshot, pub: str, psk: str, ip: str,
              name: str, backup: str) -> None:
    """Завести пира на туннеле: живой интерфейс, файл, clientsTable, сверка.

    Общий кусок для создания нового клиента и для возврата отключённого —
    разница между ними только в том, откуда взялись ключи и адрес.
    """
    block = peer_block(pub, psk, ip)

    # 1) на живую, без обрыва подключённых
    texec(t, "cat > /tmp/.awgbot_add && %s addconf %s /tmp/.awgbot_add; rm -f /tmp/.awgbot_add"
          % (t.tool, t.iface), stdin=block)

    # 2) в файл — чтобы пережило рестарт контейнера
    text = before.conf.text
    if not text.endswith("\n"):
        text += "\n"
    write_file_atomic(t, t.conf, text + "\n" + block)

    # 3) в clientsTable — иначе приложение AmneziaVPN сотрёт клиента
    table = list(before.table)
    table.append({
        "clientId": pub,
        "userData": {
            "allowedIps": "%s/32" % ip,
            "allowed_ips": "%s/32" % ip,
            "clientName": name,
            "creationDate": time.asctime(),
        },
    })
    write_file_atomic(t, CLIENTS_TABLE, json.dumps(table, indent=4, ensure_ascii=False) + "\n")

    # 4) сверка
    after = snapshot(t)
    try:
        _assert_untouched(before, after, allow_added={pub}, allow_removed=set())
        if pub not in after.runtime_keys:
            raise AwgError("Пир не появился в рантайме")
        if pub not in after.file_keys:
            raise AwgError("Пир не появился в файле конфига")
    except AwgError:
        rollback(t, backup)
        raise


def add_client(tkey: str, name: str, ip: str | None = None) -> dict:
    """Создать клиента. Возвращает словарь с ключами и адресом."""
    t = TUNNELS[tkey]
    with Lock():
        before = snapshot(t)
        backup = make_backup("before-add", tkey)

        ip = ip or next_free_ip(tkey)
        if ip in used_ips(tkey=tkey):
            raise AwgError("Адрес %s уже занят" % ip)
        priv, pub = gen_keypair(t)
        srv_pub, psk = server_keys(t)
        _put_peer(t, before, pub, psk, ip, name, backup)

        audit("ADD %s %s %s %s" % (tkey, name, ip, pub))
        return {
            "tunnel": tkey, "name": name, "ip": ip,
            "priv": priv, "pub": pub, "psk": psk, "server_pub": srv_pub,
            "created": time.time(), "backup": backup,
        }


def _delete_peer(t: Tunnel, pubkey: str) -> None:
    """Снять пира с интерфейса, из файла и из clientsTable. Вызывается под Lock().

    Откат — из снимка, снятого прямо перед этой правкой, а не из бэкапа на диске:
    в пакетной чистке бэкап один на всю пачку, и откат по нему воскресил бы уже
    удалённых клиентов.
    """
    before = snapshot(t)
    if pubkey not in before.file_keys and pubkey not in before.runtime_keys:
        raise AwgError("Такого пира на %s нет" % t.title)

    # 1) снять с живого интерфейса
    texec(t, "%s set %s peer %s remove" % (t.tool, t.iface, pubkey))

    # 2) вырезать блок из файла
    kept = [p.raw for p in before.conf.peers if p.pubkey != pubkey]
    head = before.conf.text.split("[Peer]")[0].rstrip("\n")
    write_file_atomic(t, t.conf, head + "\n\n" + "\n".join(kept))

    # 3) вычистить из clientsTable
    table = [e for e in before.table if e.get("clientId") != pubkey]
    write_file_atomic(t, CLIENTS_TABLE, json.dumps(table, indent=4, ensure_ascii=False) + "\n")

    after = snapshot(t)
    try:
        _assert_untouched(before, after, allow_added=set(), allow_removed={pubkey})
        if pubkey in after.runtime_keys or pubkey in after.file_keys:
            raise AwgError("Пир не удалился")
    except AwgError:
        restore_snapshot(t, before)
        raise

    forget_seen(t.key, pubkey)
    audit("DEL %s %s" % (t.key, pubkey))


# Срок действия конфига. День выдачи считается первым: выдали 11 сентября со
# сроком 30 — конфиг живёт по 10 октября включительно и гаснет в полночь по
# Москве с 10 на 11 октября. Москва, а не UTC, потому что владелец живёт по ней
# и «до конца дня» должно совпадать с его календарём.
MSK = ZoneInfo("Europe/Moscow")


def expires_at(created: float, days: int) -> float | None:
    """Момент отключения: полночь по Москве после последнего оплаченного дня.
    days <= 0 — бессрочный конфиг, срока нет."""
    if not days or days <= 0:
        return None
    start = datetime.datetime.fromtimestamp(created, MSK).date()
    end = start + datetime.timedelta(days=days)
    return datetime.datetime.combine(end, datetime.time(0, 0), MSK).timestamp()


def human_expiry(expires: float | None, now: float | None = None) -> str:
    """Строка для карточки: до какого числа и сколько осталось."""
    if not expires:
        return "без ограничения"
    now = now if now is not None else time.time()
    when = datetime.datetime.fromtimestamp(expires, MSK) - datetime.timedelta(seconds=1)
    left = expires - now
    if left <= 0:
        return "истёк %s" % when.strftime("%d.%m.%Y")
    if left < 3600:
        return "до %s (осталось меньше часа)" % when.strftime("%d.%m.%Y")
    if left < 86400:
        return "до %s (осталось %d ч)" % (when.strftime("%d.%m.%Y"), left // 3600)
    return "до %s (осталось %d дн)" % (when.strftime("%d.%m.%Y"), left // 86400)


def load_disabled() -> dict:
    try:
        with open(DISABLED_PATH, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return {}


def _save_disabled(data: dict) -> None:
    tmp = DISABLED_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1, sort_keys=True)
    os.replace(tmp, DISABLED_PATH)


def disabled_of(tkey: str) -> dict:
    return load_disabled().get(tkey, {})


def forget_disabled(tkey: str, pubkey: str) -> None:
    """Убрать запись об отключённом — при включении обратно или при удалении."""
    data = load_disabled()
    if data.get(tkey, {}).pop(pubkey, None) is None:
        return
    _save_disabled(data)


def disable_client(tkey: str, pubkey: str, name: str = "", reason: str = "manual") -> dict:
    """Снять пира с туннеля, но запомнить всё нужное для возврата.

    Конфиг у человека остаётся валидным: приватный ключ на его устройстве не
    менялся, и после включения обратно туннель заработает сам, без перевыпуска.
    """
    t = TUNNELS[tkey]
    with Lock():
        before = snapshot(t)
        peer = next((p for p in before.conf.peers if p.pubkey == pubkey), None)
        if peer is None:
            raise AwgError("Пира нет в конфиге %s — отключать нечего" % t.title)
        ip = peer.ip or peer_ip(before, pubkey)
        psk = peer.psk
        if not name:
            name = table_name_map(before.table).get(pubkey, "")

        backup = make_backup("before-disable", tkey)
        _delete_peer(t, pubkey)

        data = load_disabled()
        data.setdefault(tkey, {})[pubkey] = {
            "ip": ip, "name": name, "psk": psk, "at": time.time(), "reason": reason,
        }
        _save_disabled(data)
        audit("OFF %s %s %s (%s)" % (tkey, ip, pubkey, reason))
        return {"tunnel": tkey, "pub": pubkey, "ip": ip, "name": name,
                "reason": reason, "backup": backup}


def enable_client(tkey: str, pubkey: str) -> dict:
    """Вернуть отключённого пира на туннель с прежним адресом и ключами."""
    t = TUNNELS[tkey]
    with Lock():
        rec = disabled_of(tkey).get(pubkey)
        if not rec:
            raise AwgError("Этот конфиг не значится отключённым")
        before = snapshot(t)
        if pubkey in before.file_keys or pubkey in before.runtime_keys:
            forget_disabled(tkey, pubkey)
            raise AwgError("Пир уже есть на туннеле — запись об отключении убрана")
        # адрес держался занятым как раз ради этого момента, но проверим
        taken = used_ips(tkey=tkey) - {rec["ip"]}
        if rec["ip"] in taken:
            raise AwgError("Адрес %s за это время занял кто-то другой" % rec["ip"])

        psk = rec.get("psk") or server_keys(t)[1]
        backup = make_backup("before-enable", tkey)
        _put_peer(t, before, pubkey, psk, rec["ip"], rec.get("name") or "", backup)

        forget_disabled(tkey, pubkey)
        audit("ON %s %s %s" % (tkey, rec["ip"], pubkey))
        return {"tunnel": tkey, "pub": pubkey, "ip": rec["ip"],
                "name": rec.get("name") or "", "backup": backup}


def delete_client(tkey: str, pubkey: str) -> dict:
    t = TUNNELS[tkey]
    if pubkey in disabled_of(tkey):
        # отключённого на туннеле нет — удалять нечего, снимаем только запись,
        # и вместе с ней бронь адреса
        forget_disabled(tkey, pubkey)
        forget_seen(tkey, pubkey)
        audit("DEL %s %s (был отключён)" % (tkey, pubkey))
        return {"tunnel": tkey, "pub": pubkey, "backup": ""}
    with Lock():
        backup = make_backup("before-del", tkey)
        _delete_peer(t, pubkey)
        return {"tunnel": tkey, "pub": pubkey, "backup": backup}


def delete_many(tkey: str, pubkeys: list[str]) -> dict:
    """Пакетная чистка: один бэкап на всю пачку, удаление по одному со сверкой
    после каждого, всё под одной блокировкой.

    На первой же ошибке останавливаемся: уже удалённые остаются удалёнными
    (их откат не нужен — они удалены штатно и сверены), остальные не трогаются
    вовсе. Отчёт «удалено X из Y» собирает вызывающий.
    """
    t = TUNNELS[tkey]
    with Lock():
        backup = make_backup("before-cleanup", tkey)
        done: list[str] = []
        failed, err = "", ""
        for pub in pubkeys:
            try:
                _delete_peer(t, pub)
            except AwgError as e:
                failed, err = pub, str(e)
                break
            done.append(pub)
        audit("CLEANUP %s удалено %d из %d%s"
              % (tkey, len(done), len(pubkeys), (" ОСТАНОВ: %s" % err) if err else ""))
        return {"tunnel": tkey, "deleted": done, "failed": failed, "error": err,
                "total": len(pubkeys), "backup": backup}


def rename_client(tkey: str, pubkey: str, new_name: str) -> None:
    """Имя живёт только в clientsTable, туннель не трогаем вовсе."""
    t = TUNNELS[tkey]
    with Lock():
        make_backup("before-rename", tkey)
        table = clients_table(t)
        found = False
        for e in table:
            if e.get("clientId") == pubkey:
                e.setdefault("userData", {})["clientName"] = new_name
                found = True
        if not found:
            raise AwgError("Клиент не найден в clientsTable")
        write_file_atomic(t, CLIENTS_TABLE, json.dumps(table, indent=4, ensure_ascii=False) + "\n")
        audit("RENAME %s %s -> %s" % (tkey, pubkey, new_name))


def peer_ip(snap: Snapshot, pubkey: str) -> str:
    """Адрес пира по снимку туннеля: сначала файл, потом память интерфейса."""
    for p in snap.conf.peers:
        if p.pubkey == pubkey and p.ip:
            return p.ip
    allowed = (snap.runtime.get(pubkey) or {}).get("allowed", "")
    return allowed.split(",")[0].split("/")[0].strip()


def adopt_client(tkey: str, pubkey: str, name: str, ip: str | None = None) -> dict:
    """Дописать в clientsTable пира, который живёт в туннеле, но в таблице его нет.

    Такие пиры остаются от правок мимо бота. Для приложения AmneziaVPN таблица —
    единственный список клиентов, и при следующем «Сохранить» оно вычистит из
    туннеля всё, чего в ней не увидело (инцидент 06.08.2026). Туннель здесь не
    трогаем вовсе: как и rename_client, правится только таблица.
    """
    t = TUNNELS[tkey]
    with Lock():
        before = snapshot(t)
        if pubkey not in before.file_keys and pubkey not in before.runtime_keys:
            raise AwgError("Такого пира на %s нет — в таблицу дописывать нечего" % t.title)
        if pubkey in before.table_keys:
            raise AwgError("Пир уже есть в clientsTable")
        ip = ip or peer_ip(before, pubkey)
        if not ip:
            raise AwgError("Не удалось определить адрес пира — укажите его явно")

        make_backup("before-adopt", tkey)
        table = list(before.table)
        table.append({
            "clientId": pubkey,
            "userData": {
                "allowedIps": "%s/32" % ip,
                "allowed_ips": "%s/32" % ip,
                "clientName": name,
                "creationDate": time.asctime(),
            },
        })
        write_file_atomic(t, CLIENTS_TABLE, json.dumps(table, indent=4, ensure_ascii=False) + "\n")

        after = snapshot(t)
        try:
            _assert_untouched(before, after, allow_added=set(), allow_removed=set())
            if pubkey not in after.table_keys:
                raise AwgError("Пир не появился в clientsTable")
            if after.table_keys - before.table_keys != {pubkey}:
                raise AwgError("В clientsTable изменилось что-то ещё")
        except AwgError:
            # правился только один файл — возвращаем ровно его
            write_file_atomic(t, CLIENTS_TABLE,
                              json.dumps(before.table, indent=4, ensure_ascii=False) + "\n")
            raise

        audit("ADOPT %s %s %s %s" % (tkey, name, ip, pubkey))
        return {"tunnel": tkey, "pub": pubkey, "ip": ip, "name": name}


def _restore(t: Tunnel, conf_text: str, table_text: str | None) -> None:
    write_file_atomic(t, t.conf, conf_text)
    # addconf только добавляет — вернёт снятых, не тронув остальных
    peers_only = "".join(p.raw + "\n" for p in parse_conf(conf_text).peers)
    texec(t,
          "cat > /tmp/.awgbot_rb && %s addconf %s /tmp/.awgbot_rb; rm -f /tmp/.awgbot_rb"
          % (t.tool, t.iface), stdin=peers_only)
    if table_text is not None:
        write_file_atomic(t, CLIENTS_TABLE, table_text)


def rollback(t: Tunnel, backup: str) -> None:
    """Вернуть файл и clientsTable из бэкапа и доподнять недостающих пиров вживую."""
    try:
        conf_path = os.path.join(backup, "%s.conf" % t.key)
        tab_path = os.path.join(backup, "%s.clientsTable" % t.key)
        if os.path.exists(conf_path):
            table_text = (open(tab_path, encoding="utf-8").read()
                          if os.path.exists(tab_path) else None)
            _restore(t, open(conf_path, encoding="utf-8").read(), table_text)
        audit("ROLLBACK %s from %s" % (t.key, backup))
    except Exception as e:  # откат не должен маскировать исходную ошибку
        audit("ROLLBACK FAILED %s from %s: %s" % (t.key, backup, e))


def restore_snapshot(t: Tunnel, snap: Snapshot) -> None:
    """Откат к снимку, снятому в этой же операции: нужен там, где бэкап на диске
    описывает состояние до целой пачки правок, а вернуть надо только последнюю."""
    try:
        _restore(t, snap.conf.text,
                 json.dumps(snap.table, indent=4, ensure_ascii=False) + "\n")
        audit("ROLLBACK %s к снимку операции" % t.key)
    except Exception as e:
        audit("ROLLBACK FAILED %s к снимку операции: %s" % (t.key, e))


# --------------------------------------------------------------------------
# проверка целостности («опросник»)
# --------------------------------------------------------------------------

def integrity(tkey: str) -> dict:
    t = TUNNELS[tkey]
    snap = snapshot(t)
    fk, rk, tk = snap.file_keys, snap.runtime_keys, snap.table_keys
    return {
        "tunnel": tkey,
        "title": t.title,
        "file": len(fk),
        "runtime": len(rk),
        "table": len(tk),
        "file_not_runtime": sorted(fk - rk),
        "runtime_not_file": sorted(rk - fk),
        "file_not_table": sorted(fk - tk),
        "table_not_file": sorted(tk - fk),
        "ok": not (fk ^ rk) and not (fk - tk),
    }


def ip_key(ip: str) -> list[int]:
    try:
        return [int(n) for n in ip.split(".")]
    except (ValueError, AttributeError):
        return [999]


def name_key(name: str) -> str:
    """«ё» в юникоде стоит после «я», поэтому «Ёлка» при обычном casefold уезжала
    в самый конец списка. Для человека это выглядит поломкой, а не сортировкой."""
    return name.casefold().replace("ё", "е")


def client_sort_key(c: dict):
    """Сортировка списка — по именам: людям так искать проще, чем по адресу.
    Безымянные (их имени нет в clientsTable) уходят в конец, там уже по адресу."""
    if c.get("named"):
        return (0, name_key(c["name"]), ip_key(c["ip"]))
    return (1, "", ip_key(c["ip"]))


def load_lastseen() -> dict:
    try:
        with open(LASTSEEN_PATH, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return {}


def record_seen(tkey: str, clients: list[dict]) -> None:
    """Запомнить время рукопожатия для тех, у кого оно есть. Только вперёд:
    значение в файле никогда не уменьшается, иначе рестарт контейнера стёр бы
    историю ровно так же, как стирает её сам `awg show`."""
    data = load_lastseen()
    seen = dict(data.get(tkey, {}))
    changed = False
    for c in clients:
        hs = c.get("handshake") or 0
        if hs > seen.get(c["pub"], 0):
            seen[c["pub"]] = hs
            changed = True
    # пиры, которых на туннеле больше нет, в файле не держим
    alive = {c["pub"] for c in clients}
    for pub in list(seen):
        if pub not in alive:
            del seen[pub]
            changed = True
    if not changed:
        return
    data[tkey] = seen
    tmp = LASTSEEN_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1, sort_keys=True)
    os.replace(tmp, LASTSEEN_PATH)


def forget_seen(tkey: str, pubkey: str) -> None:
    data = load_lastseen()
    if data.get(tkey, {}).pop(pubkey, None) is None:
        return
    tmp = LASTSEEN_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1, sort_keys=True)
    os.replace(tmp, LASTSEEN_PATH)


def list_clients(tkey: str) -> list[dict]:
    """Единый список клиентов туннеля: имя, адрес, активность, трафик.

    Время последнего рукопожатия — максимум из живого рантайма и сохранённого:
    рантайм точнее, но обнуляется при перезапуске контейнера, файл переживает.
    """
    t = TUNNELS[tkey]
    snap = snapshot(t)
    names = table_name_map(snap.table)
    seen = load_lastseen().get(tkey, {})
    now = time.time()
    res = []
    for p in snap.conf.peers:
        rt = snap.runtime.get(p.pubkey, {})
        hs = max(rt.get("handshake", 0), seen.get(p.pubkey, 0))
        name = (names.get(p.pubkey) or "").strip()
        res.append({
            "tunnel": tkey,
            "pub": p.pubkey,
            "ip": p.ip,
            "name": name or "(без имени)",
            "named": bool(name),
            "handshake": hs,
            "idle": (now - hs) if hs else None,
            "rx": rt.get("rx", 0),
            "tx": rt.get("tx", 0),
            "in_runtime": p.pubkey in snap.runtime,
            "in_table": p.pubkey in snap.table_keys,
        })
    # пиры, живущие только в рантайме — тоже показать, это аномалия
    for pub, rt in snap.runtime.items():
        if pub in snap.file_keys:
            continue
        name = (names.get(pub) or "").strip()
        hs = max(rt.get("handshake", 0), seen.get(pub, 0))
        res.append({
            "tunnel": tkey, "pub": pub,
            "ip": rt["allowed"].split("/")[0],
            "name": name or "(только в памяти!)",
            "named": bool(name),
            "handshake": hs,
            "idle": (now - hs) if hs else None,
            "rx": rt.get("rx", 0), "tx": rt.get("tx", 0),
            "in_runtime": True, "in_table": pub in snap.table_keys,
        })
    # отключённых на сервере нет вовсе — подмешиваем из своей записи, иначе их
    # не будет видно в списке и включить обратно будет неоткуда
    for pub, off in disabled_of(tkey).items():
        hs = seen.get(pub, 0)
        res.append({
            "tunnel": tkey, "pub": pub,
            "ip": off.get("ip", ""),
            "name": off.get("name") or "(без имени)",
            "named": bool(off.get("name")),
            "handshake": hs,
            "idle": (now - hs) if hs else None,
            "rx": 0, "tx": 0,
            "in_runtime": False, "in_table": False,
            "disabled": True, "disabled_at": off.get("at"),
            "disabled_reason": off.get("reason", "manual"),
        })
    for c in res:
        c.setdefault("disabled", False)
    res.sort(key=client_sort_key)
    return res


# порог молчания для чистки: ровно две недели, без переключателей
STALE_AFTER = 14 * 86400


def is_stale(c: dict, threshold: int = STALE_AFTER) -> bool:
    """Кандидат на чистку: молчит дольше порога либо не выходил на связь ни разу.

    «Ни разу» — тоже кандидат: чаще всего это конфиг, который человеку выдали и
    он им так и не воспользовался. Но сюда же попадает и конфиг, созданный час
    назад, поэтому в списке такие видно отдельно — решает всё равно человек.
    """
    if c.get("disabled"):
        return False          # молчит по нашей же воле, чистить нечего
    idle = c.get("idle")
    return idle is None or idle >= threshold


def stale_clients(clients: list[dict], threshold: int = STALE_AFTER) -> list[dict]:
    """Отбор кандидатов из готового списка. Чистая функция: ни докера, ни сети."""
    return [c for c in clients if is_stale(c, threshold)]


# --------------------------------------------------------------------------
# живой ListenPort
# --------------------------------------------------------------------------

def listen_port(t: Tunnel) -> int:
    """Порт для Endpoint и подписей: ListenPort из живого серверного конфига.

    Константа Tunnel.port (сейчас 46102) — только запасной вариант, если файла
    нет, ключ отсутствует или значение не является портом 1..65535.
    """
    try:
        raw = parse_conf(read_file(t, t.conf)).params.get("ListenPort", "")
        p = int(str(raw).strip())
        if 1 <= p <= 65535:
            return p
    except (TypeError, ValueError, AwgError, OSError):
        pass
    except Exception:
        pass
    return t.port


def tunnel_title(t: Tunnel) -> str:
    """Заголовок туннеля с актуальным портом вместо, возможно, устаревшего в константе."""
    p = listen_port(t)
    new, n = re.subn(r"порт\s+\d+", "порт %d" % p, t.title, count=1)
    title = new if n else t.title
    label = server_label(t)
    return "%s · %s" % (label, title) if label else title


# --------------------------------------------------------------------------
# генерация клиентских конфигов
# --------------------------------------------------------------------------

# RandomTrailers — параметр AWG 3.1: случайный хвост к каждому пакету. Обязан
# совпадать на сервере и клиенте, поэтому клиенту его нужно выдать. Пока в
# серверном конфиге ключа нет, в клиентские конфиги он не попадает.
# HeaderProtectionKey (шифрование заголовков) тоже обязан совпадать; тайминги
# (Rekey*, RejectAfterTime, KeepaliveTimeout, MaxHandshakeAttempts) клиенту
# выдаём такими же, как у сервера, — так делает и экспорт приложения.
# DisableCookies — чисто серверный, клиенту не нужен.
AWG_PARAM_ORDER = ["Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4",
                   "H1", "H2", "H3", "H4", "I1", "I2", "I3", "I4", "I5",
                   "RandomTrailers", "HeaderProtectionKey", "ContentPaddingAddition",
                   "AdvancedSecurity", "RekeyAfterTime", "RekeyTimeout",
                   "RejectAfterTime", "KeepaliveTimeout", "MaxHandshakeAttempts"]


# Ключи, по которым текущий amnezia-client (hasAwg3Markers / awgVersionOf)
# считает конфиг AWG 3.1. DisableCookies клиенту не выдаём, поэтому в эту
# проверку он не входит — на практике его сопровождают другие маркеры 3.1.
AWG3_MARKER_KEYS = (
    "HeaderProtectionKey", "ContentPaddingAddition",
    "RekeyAfterTime", "RekeyTimeout", "RejectAfterTime",
    "KeepaliveTimeout", "MaxHandshakeAttempts",
)


def protocol_version_for(t: Tunnel, params: dict[str, str] | None = None) -> str | None:
    """Значение protocol_version для vpn://, либо None для чистого WireGuard."""
    if not t.obfuscated:
        return None
    p = obfuscation_params(t) if params is None else params
    if any((p.get(k) or "").strip() for k in AWG3_MARKER_KEYS):
        return "3.1"
    rt = (p.get("RandomTrailers") or "").strip().lower()
    if rt and rt not in ("off", "false", "0"):
        return "3.1"
    return "2"


def obfuscation_params(t: Tunnel) -> dict[str, str]:

    """Параметры обфускации читаются из живого конфига сервера, не хардкодятся:
    у AWG 2.0 H1..H4 — диапазоны, и клиент обязан прописать их дословно."""
    if not t.obfuscated:
        return {}
    sc = parse_conf(read_file(t, t.conf))
    params = {k: sc.params[k] for k in AWG_PARAM_ORDER if k in sc.params}
    # На сервере пустые I2..I5 нельзя держать живыми строками (`awg setconf`
    # их отвергает), поэтому в awg0.conf они либо закомментированы, либо
    # отсутствуют. Для vpn:// (как в экспорте Amnezia) пустые I2..I5 всё
    # равно нужны, если задан хотя бы один I-параметр.
    if any((params.get(k) or "").strip() for k in ("I1", "I2", "I3", "I4", "I5")):
        for k in ("I1", "I2", "I3", "I4", "I5"):
            params.setdefault(k, "")
    return params


def build_conf(t: Tunnel, priv: str, ip: str, srv_pub: str, psk: str,
               dns_placeholder: bool = False, keep_empty_i: bool = False) -> str:
    """Клиентский .conf — для приложения AmneziaWG и любого WireGuard-клиента.

    keep_empty_i: оставлять пустые `I2 = … I5 =`. Приложения Amnezia их переваривают
    (так выглядит их собственный экспорт), а вот `awg setconf` из amneziawg-tools на
    пустой строке падает с «Line unrecognized». Поэтому в самостоятельный .conf,
    который человек может скормить wg-quick, пустые I-параметры не пишем.
    """
    dns = "$PRIMARY_DNS, $SECONDARY_DNS" if dns_placeholder else "%s, %s" % (DNS1, DNS2)
    lines = [
        "[Interface]",
        "Address = %s/32" % ip,
        "DNS = %s" % dns,
        "PrivateKey = %s" % priv,
    ]
    for k, v in obfuscation_params(t).items():
        if not v and k.startswith("I") and not keep_empty_i:
            continue
        lines.append("%s = %s" % (k, v))
    lines += [
        "",
        "[Peer]",
        "PublicKey = %s" % srv_pub,
        "PresharedKey = %s" % psk,
        "AllowedIPs = 0.0.0.0/0, ::/0",
        "Endpoint = %s:%d" % (host_of(t), listen_port(t)),
        "PersistentKeepalive = 25",
        "",
    ]
    return "\n".join(lines)


def qcompress(data: bytes) -> bytes:
    """Аналог Qt qCompress: 4 байта big-endian длины + zlib."""
    return struct.pack(">I", len(data)) + zlib.compress(data, 8)


def build_vpn_link(t: Tunnel, priv: str, pub: str, ip: str, srv_pub: str,
                   psk: str, description: str) -> str:
    """Нативный конфиг приложения AmneziaVPN: vpn:// + base64url(qCompress(json))."""
    params = obfuscation_params(t)
    # для приложения AmneziaVPN повторяем его собственный экспорт один в один,
    # включая пустые I2..I5 — этот вид проверен рабочим файлом владельца
    conf_text = build_conf(t, priv, ip, srv_pub, psk,
                           dns_placeholder=True, keep_empty_i=True)

    port = listen_port(t)
    last_config: dict = dict(params)
    last_config.update({
        "allowed_ips": ["0.0.0.0/0", "::/0"],
        "clientId": pub,
        "client_ip": ip,
        "client_priv_key": priv,
        "client_pub_key": pub,
        "config": conf_text,
        "hostName": host_of(t),
        "mtu": "1280",
        "persistent_keep_alive": "25",
        "port": port,
        "psk_key": psk,
        "server_pub_key": srv_pub,
    })

    proto: dict = dict(params)
    proto.update({
        "last_config": json.dumps(last_config, indent=4, sort_keys=True, ensure_ascii=False) + "\n",
        "port": str(port),
        "subnet_address": "10.8.1.0",
        "transport_proto": "udp",
    })
    # Текущий amnezia-client (dev): protocols::awg::awgV3 = "3.1",
    # awgV2 = "2". Версию он в основном определяет по маркерам 3.1
    # (HeaderProtectionKey, ContentPaddingAddition, тайминги, RandomTrailers),
    # но в vpn:// официально пишется "3.1", когда эти маркеры есть.
    ver = protocol_version_for(t, params)
    if ver:
        proto["protocol_version"] = ver

    payload = {
        "containers": [{t.vpn_proto: proto, "container": t.vpn_container}],
        "defaultContainer": t.vpn_container,
        "description": description,
        "dns1": DNS1,
        "dns2": DNS2,
        "hostName": host_of(t),
    }
    raw = json.dumps(payload, indent=4, sort_keys=True, ensure_ascii=False).encode("utf-8")
    b64 = base64.b64encode(qcompress(raw)).decode("ascii")
    return "vpn://" + b64.replace("+", "-").replace("/", "_").rstrip("=")


# --------------------------------------------------------------------------
# CLI для ручной проверки
# --------------------------------------------------------------------------

if __name__ == "__main__":
    import sys
    os.makedirs(BASE, exist_ok=True)
    cmd = sys.argv[1] if len(sys.argv) > 1 else "check"
    if cmd == "check":
        for k in TUNNELS:
            print(json.dumps(integrity(k), ensure_ascii=False, indent=2))
    elif cmd == "list":
        for c in list_clients(sys.argv[2]):
            print("%-14s %-28s hs=%s" % (c["ip"], c["name"][:28], int(c["idle"]) if c["idle"] else "-"))
    elif cmd == "free":
        print(next_free_ip(sys.argv[2] if len(sys.argv) > 2 else None))
    elif cmd == "backup":
        print(make_backup("manual"))
    elif cmd == "add":
        print(json.dumps(add_client(sys.argv[2], sys.argv[3]), ensure_ascii=False, indent=2))
    elif cmd == "del":
        print(json.dumps(delete_client(sys.argv[2], sys.argv[3]), ensure_ascii=False))
    else:
        print("check | list <tun> | free [tun] | backup | add <tun> <name> | del <tun> <pub>")
