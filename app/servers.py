# -*- coding: utf-8 -*-
"""Список серверов бота: хранится в /data/servers.json, правится из меню.

Основной сервер (туннель awg2) — локальный docker, там же живёт сам бот.
Убрать можно любой сервер, кроме последнего; сервер по умолчанию — поле "default".
Остальные — по SSH с общим ключом бота (data/ssh/id_ed25519), у каждого свой
закреплённый known_hosts. Добавление: пароль root используется ОДИН раз, чтобы
поставить на сервер обёртку /usr/local/bin/awgbot-remote и дописать ключ бота в
authorized_keys с restrict/from/command; дальше бот ходит только по ключу.
Пароль не пишется ни на диск, ни в журнал, ни в состояние.
"""
from __future__ import annotations

import base64
import dataclasses
import glob
import hashlib
import json
import os
import re
import threading
import time

import awgctl
from awgctl import AwgError, Tunnel, TUNNELS

# что было зашито в код до servers.json — из этого заполняется файл при первом запуске
DEFAULTS = awgctl.BUILTIN_TUNNELS
LOCAL_KEY = "awg2"
WRAPPER_DST = "/usr/local/bin/awgbot-remote"
WRAPPER_LOG = "/var/log/awgbot-remote.log"
CONTAINER = "amnezia-awg2"
CONF = "/opt/amnezia/awg/awg0.conf"
MAIN_IP = os.environ.get("AWGBOT_MAIN_IP") or awgctl.MAIN_IP
_FIELDS = {f.name for f in dataclasses.fields(Tunnel)}


def servers_path() -> str:
    return os.path.join(awgctl.BASE, "servers.json")


def removed_dir() -> str:
    return os.path.join(awgctl.BASE, "removed-servers")


def wrapper_src() -> str:
    env = os.environ.get("AWGBOT_WRAPPER")
    if env:
        return env
    here = os.path.dirname(os.path.abspath(__file__))
    for cand in (os.path.join(here, "remote", "awgbot-remote"),
                 os.path.join(here, "..", "remote", "awgbot-remote")):
        if os.path.exists(cand):
            return cand
    raise AwgError("Нет файла обёртки awgbot-remote в образе бота")


def tunnel_to_dict(t: Tunnel) -> dict:
    return dataclasses.asdict(t)


def tunnel_from_dict(d: dict) -> Tunnel:
    return Tunnel(**{k: v for k, v in d.items() if k in _FIELDS})


def _write_json(path: str, data) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def _seed() -> list[Tunnel]:
    """Первый запуск: то, что было в коде. Риге выдаём свой known_hosts из общего."""
    out = []
    for k, t in DEFAULTS.items():
        if t.ssh and not t.known_hosts:
            name = "known_hosts.%s" % k
            dst = os.path.join(awgctl.SSH_DIR, name)
            if not os.path.exists(dst) and os.path.exists(awgctl.SSH_KNOWN_HOSTS):
                with open(awgctl.SSH_KNOWN_HOSTS, encoding="utf-8") as f:
                    lines = [ln for ln in f if ln.split(" ", 1)[0].strip("[]").split("]:")[0] == t.ssh.split("@")[-1]]
                with open(dst, "w", encoding="utf-8") as f:
                    f.writelines(lines)
                os.chmod(dst, 0o644)
            if os.path.exists(dst):
                t = dataclasses.replace(t, known_hosts=name)
        out.append(t)
    return out


def load_servers() -> list[Tunnel]:
    try:
        with open(servers_path(), encoding="utf-8") as f:
            raw = json.load(f)
        items = [tunnel_from_dict(d) for d in raw.get("servers", [])]
    except FileNotFoundError:
        return []
    except (ValueError, TypeError) as e:
        raise AwgError("servers.json не читается: %s" % e)
    return items


def load_default() -> str:
    """Ключ сервера по умолчанию из servers.json ("" — в файле не записан)."""
    try:
        with open(servers_path(), encoding="utf-8") as f:
            return str(json.load(f).get("default") or "")
    except (OSError, ValueError, TypeError, AttributeError):
        return ""


# --------------------------------------------------------------------------
# собственный адрес бота
# --------------------------------------------------------------------------

SELF_IP = ""            # публичный IP сервера, на котором работает бот (кэш процесса)
_IPV4 = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
DETECT_URLS = ("https://api.ipify.org", "https://ifconfig.me/ip", "https://icanhazip.com")


def _valid_ip(s: str) -> bool:
    return bool(s) and bool(_IPV4.match(s)) and all(int(x) <= 255 for x in s.split("."))


def load_self_ip() -> str:
    """Запомненный адрес из servers.json ("" — не записан)."""
    try:
        with open(servers_path(), encoding="utf-8") as f:
            ip = str(json.load(f).get("self_ip") or "").strip()
    except (OSError, ValueError, TypeError, AttributeError):
        return ""
    return ip if _valid_ip(ip) else ""


def detect_public_ip() -> str:
    """Один раз спросить у внешнего сервиса, какой у нас публичный адрес."""
    import urllib.request
    for url in DETECT_URLS:
        try:
            with urllib.request.urlopen(url, timeout=4) as r:
                ip = r.read(64).decode("ascii", "replace").strip()
            if _valid_ip(ip):
                return ip
        except Exception:
            continue
    return ""


def ensure_self_ip(detect=None) -> str:
    """Свой публичный адрес бота: AWGBOT_MAIN_IP (главнее всего) → записанный в
    servers.json → встроенный → определить через сеть. Найденное запоминается в
    servers.json ("self_ip"), так что сеть нужна один раз. Он же — from= в
    authorized_keys удалённых серверов."""
    global SELF_IP, MAIN_IP
    ip = (os.environ.get("AWGBOT_MAIN_IP") or "").strip()
    if not _valid_ip(ip):
        ip = load_self_ip()
    if not _valid_ip(ip) and _valid_ip(MAIN_IP or ""):
        ip = MAIN_IP
    if not _valid_ip(ip):
        try:
            ip = (detect or detect_public_ip)() or ""
        except Exception:
            ip = ""
    if not _valid_ip(ip):
        return ""
    SELF_IP = ip
    MAIN_IP = ip
    if os.path.exists(servers_path()) and load_self_ip() != ip:
        save_servers(load_servers() or list(TUNNELS.values()))
        awgctl.audit("SELF_IP saved")
    return ip


def docker_gateway() -> str:
    """Адрес шлюза docker-сети бота (хост с точки зрения контейнера), из /proc/net/route."""
    try:
        with open("/proc/net/route", encoding="ascii") as f:
            next(f)
            for ln in f:
                c = ln.split()
                if len(c) > 2 and c[1] == "00000000":
                    b = bytes.fromhex(c[2])[::-1]
                    return ".".join(str(x) for x in b)
    except (OSError, ValueError, StopIteration):
        pass
    return ""


def is_self(host: str) -> bool:
    """Адрес — это сам сервер бота: его публичный IP, loopback или шлюз docker."""
    if not host:
        return False
    if host in (MAIN_IP, SELF_IP) or host.startswith("127.") or host in ("0.0.0.0", "172.17.0.1"):
        return True
    if host == docker_gateway():
        return True
    return any(host == awgctl.host_of(t) for t in TUNNELS.values() if not awgctl.is_remote(t) and awgctl.host_of(t))


def local_server() -> Tunnel | None:
    for t in TUNNELS.values():
        if not awgctl.is_remote(t):
            return t
    return None


def pick_default(items: list[Tunnel], wanted: str = "") -> str:
    """Сервер по умолчанию: записанный, если он ещё в списке, иначе первый из списка."""
    keys = [t.key for t in items]
    if wanted in keys:
        return wanted
    return keys[0] if keys else ""


def save_servers(items: list[Tunnel], default: str | None = None) -> None:
    default = pick_default(items, awgctl.DEFAULT_KEY if default is None else default)
    data = {"version": 1, "default": default}
    ip = SELF_IP or load_self_ip()
    if ip:
        data["self_ip"] = ip
    data["servers"] = [tunnel_to_dict(t) for t in items]
    _write_json(servers_path(), data)


def apply(items: list[Tunnel], default: str | None = None) -> None:
    """Подменить содержимое TUNNELS на месте: bot.py и awgctl держат ссылку на него."""
    keep = {t.key for t in items}
    for k in list(TUNNELS):
        if k not in keep:
            TUNNELS.pop(k, None)
    for t in items:
        TUNNELS[t.key] = t
    awgctl.DEFAULT_KEY = pick_default(items, awgctl.DEFAULT_KEY if default is None else default)


def init_servers() -> list[Tunnel]:
    """Прочитать servers.json. Файла нет (самый первый запуск) — создать из
    встроенного описания. Если сервер из файла убрали, обратно он не
    возвращается. Старый файл без "default" получает его: локальный awg2,
    пока он есть, иначе первый сервер."""
    global SELF_IP
    SELF_IP = load_self_ip() or SELF_IP
    items = load_servers()
    wanted = load_default()
    if not items:
        items = _seed()
        wanted = wanted or LOCAL_KEY
    if not wanted or wanted not in [t.key for t in items]:
        wanted = LOCAL_KEY if any(t.key == LOCAL_KEY for t in items) else pick_default(items)
    if not os.path.exists(servers_path()) or load_default() != wanted:
        save_servers(items, wanted)
        awgctl.audit("SERVERS saved: %s default=%s" % (",".join(t.key for t in items), wanted))
    apply(items, wanted)
    return items


def _host_of_ssh(t: Tunnel) -> str:
    return t.ssh.split("@")[-1] if t.ssh else ""


def find_by_host(host: str) -> Tunnel | None:
    for t in TUNNELS.values():
        if t.ssh and _host_of_ssh(t) == host:
            return t
    return None


# --------------------------------------------------------------------------
# добавление
# --------------------------------------------------------------------------

HOST_RE = re.compile(r"^(?:([a-z_][a-z0-9_-]{0,31})@)?((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?$")


def parse_target(text: str) -> tuple[str, str, int]:
    """«1.2.3.4», «1.2.3.4:2222», «root@1.2.3.4» → (user, host, port)."""
    m = HOST_RE.match((text or "").strip())
    if not m:
        raise AwgError("Нужен IPv4-адрес: <code>1.2.3.4</code>, можно с портом "
                       "<code>1.2.3.4:2222</code> или пользователем <code>root@1.2.3.4</code>")
    user, host, port = m.group(1) or "root", m.group(2), int(m.group(3) or 22)
    if any(int(x) > 255 for x in host.split(".")) or not 1 <= port <= 65535:
        raise AwgError("Адрес или порт вне диапазона")
    return user, host, port


def key_for_host(host: str) -> str:
    return "s" + host.replace(".", "_")


def fingerprint(key_b64: str) -> str:
    blob = base64.b64decode(key_b64)
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


class ParamikoConn:
    """Одноразовое подключение по паролю. Ключ хоста запоминается, не проверяется
    (его ещё негде проверить) — отпечаток показывается владельцу и закрепляется."""

    def __init__(self, host: str, port: int, user: str, password: str):
        import paramiko
        seen = {}

        class _Pin(paramiko.MissingHostKeyPolicy):
            def missing_host_key(self, client, hostname, key):
                seen["key"] = key

        self.c = paramiko.SSHClient()
        self.c.set_missing_host_key_policy(_Pin())
        try:
            self.c.connect(host, port=port, username=user, password=password, timeout=15,
                           auth_timeout=20, banner_timeout=20, look_for_keys=False,
                           allow_agent=False)
        except paramiko.AuthenticationException:
            raise AwgError("Пароль не подошёл")
        except Exception as e:
            raise AwgError("Не удалось подключиться к %s:%d: %s" % (host, port, e.__class__.__name__))
        k = seen.get("key") or self.c.get_transport().get_remote_server_key()
        self.key_type, self.key_b64 = k.get_name(), k.get_base64()

    def run(self, cmd: str, stdin: str | None = None, timeout: int = 60):
        i, o, e = self.c.exec_command(cmd, timeout=timeout)
        if stdin is not None:
            i.write(stdin)
        i.channel.shutdown_write()
        out = o.read().decode("utf-8", "replace")
        err = e.read().decode("utf-8", "replace")
        return out, err, o.channel.recv_exit_status()

    def close(self):
        try:
            self.c.close()
        except Exception:
            pass


def bot_pubkey() -> str:
    path = awgctl.SSH_KEY + ".pub"
    try:
        with open(path, encoding="utf-8") as f:
            pub = f.read().strip()
    except OSError:
        raise AwgError("Нет ключа бота %s" % path)
    if not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]{40,100}( [A-Za-z0-9@._-]{1,64})?", pub):
        raise AwgError("Ключ бота в неожиданном формате")
    return pub


def auth_line(pub: str) -> str:
    return 'restrict,from="%s",command="%s" %s' % (MAIN_IP, WRAPPER_DST, pub)


def _must(conn, cmd, what, stdin=None):
    out, err, rc = conn.run(cmd, stdin=stdin)
    if rc != 0:
        raise AwgError("%s: %s" % (what, (err.strip() or out.strip() or "rc=%d" % rc)[:200]))
    return out


def add_server(target: str, password: str, name: str, flag: str = "",
               progress=None, connect=None, update: bool = False, key: str | None = None) -> dict:
    """Подключить сервер. Возвращает {"tunnel", "fingerprint", "port", "peers", "key_added"}.

    update=True — сервер уже есть в списке: переустановить обёртку и ключ
    (идемпотентно), обновить запись, ключ туннеля оставить прежним.
    """
    say = progress or (lambda s: None)
    user, host, port = parse_target(target)
    existing = find_by_host(host)
    if existing and not update:
        raise AwgError("Сервер %s уже добавлен: %s" % (host, awgctl.server_label(existing) or existing.key))
    if is_self(host):
        raise AwgError("Это сам сервер бота — он добавляется без SSH и пароля")
    name = (name or "").strip()[:32] or host
    tkey = existing.key if existing else (key or key_for_host(host))
    pub = bot_pubkey()
    with open(wrapper_src(), encoding="utf-8") as f:
        wrapper = f.read()

    say("Подключаюсь к %s…" % host)
    conn = (connect or ParamikoConn)(host, port, user, password)
    password = None                                   # дальше пароль не нужен
    ts = time.strftime("%Y%m%d-%H%M%S")
    undo: list[str] = []
    kh_name = "known_hosts.%s" % tkey
    kh_path = os.path.join(awgctl.SSH_DIR, kh_name)
    kh_backup = None
    try:
        fp = fingerprint(conn.key_b64)
        say("Ключ сервера: %s %s\nПроверяю docker и AmneziaWG…" % (conn.key_type, fp))
        _must(conn, "command -v docker >/dev/null && command -v python3 >/dev/null",
              "На сервере нет docker или python3")
        out = _must(conn, "docker inspect -f '{{.State.Running}}' %s" % CONTAINER,
                    "Нет контейнера %s" % CONTAINER)
        if out.strip() != "true":
            raise AwgError("Контейнер %s не запущен" % CONTAINER)
        _must(conn, "docker exec %s test -f %s" % (CONTAINER, CONF), "Нет %s в контейнере" % CONF)

        say("Ставлю обёртку и ключ бота…")
        out = _must(conn,
                    "umask 077; mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys "
                    "&& chmod 600 ~/.ssh/authorized_keys "
                    "&& cp -a ~/.ssh/authorized_keys ~/.ssh/authorized_keys.bak-awgbot-%s "
                    "&& if [ -e %s ]; then cp -a %s %s.bak-awgbot-%s && echo existed; else echo new; fi"
                    % (ts, WRAPPER_DST, WRAPPER_DST, WRAPPER_DST, ts), "Бэкап authorized_keys")
        if out.strip().endswith("existed"):
            undo.append("cp -a %s.bak-awgbot-%s %s" % (WRAPPER_DST, ts, WRAPPER_DST))
        else:
            undo.append("rm -f %s" % WRAPPER_DST)
        _must(conn, "cat > %s.new && chmod 755 %s.new && chown root:root %s.new && mv %s.new %s "
                    "&& touch %s && chmod 600 %s"
              % ((WRAPPER_DST,) * 5 + (WRAPPER_LOG, WRAPPER_LOG)), "Установка обёртки", stdin=wrapper)
        key_b64 = pub.split()[1]
        out = _must(conn,
                    "if grep -qF '%s' ~/.ssh/authorized_keys; then echo present; else "
                    "sed -i -e '$a\\' ~/.ssh/authorized_keys; printf '%%s\\n' '%s' >> ~/.ssh/authorized_keys "
                    "&& echo added; fi" % (key_b64, auth_line(pub)), "Запись ключа")
        key_added = out.strip().endswith("added")
        if key_added:
            undo.append("cp -a ~/.ssh/authorized_keys.bak-awgbot-%s ~/.ssh/authorized_keys" % ts)

        # закрепляем ключ хоста: ssh бота дальше пускает только к нему
        os.makedirs(awgctl.SSH_DIR, exist_ok=True)
        if os.path.exists(kh_path):
            with open(kh_path, encoding="utf-8") as f:
                kh_backup = f.read()
        hostspec = host if port == 22 else "[%s]:%d" % (host, port)
        with open(kh_path, "w", encoding="utf-8") as f:
            f.write("%s %s %s\n" % (hostspec, conn.key_type, conn.key_b64))
        os.chmod(kh_path, 0o644)

        say("Проверяю вход по ключу бота…")
        t = Tunnel(key=tkey, container=CONTAINER, iface="awg0", conf=CONF, tool="awg", port=0,
                   obfuscated=True, vpn_container=CONTAINER, vpn_proto="awg", title="",
                   server=name, flag=(flag or "").strip()[:8], host=host,
                   ssh="%s@%s" % (user, host), ssh_port=port, moved_at=0,
                   vpn_desc=(existing.vpn_desc if existing else "VPN %s" % name),
                   note=(existing.note if existing else ""), known_hosts=kh_name)
        awgctl._HOST_DOWN.pop(t.ssh, None)
        conf_text, _, _ = awgctl.rexec(t, "exec cat %s" % CONF)
        sc = awgctl.parse_conf(conf_text)
        try:
            lport = int(sc.params.get("ListenPort", ""))
        except ValueError:
            raise AwgError("В awg0.conf нет ListenPort")
        awgctl.rexec(t, "inspect")
        ver = awgctl.protocol_version_for(t, {k: sc.params[k] for k in awgctl.AWG_PARAM_ORDER
                                             if k in sc.params}) or "2"
        t = dataclasses.replace(t, port=lport, title="AmneziaWG %s · порт %d" % (ver, lport))
        if existing:                                      # обновление обёртки не должно менять настройки сервера
            t = dataclasses.replace(t, accepts_new=existing.accepts_new, moved_at=existing.moved_at)

        cur = load_servers() or list(TUNNELS.values())
        if existing:                                      # обновление не меняет место в списке
            items = [t if o.key == tkey else o for o in cur]
        else:
            items = [o for o in cur if o.key != tkey] + [t]
        save_servers(items)                               # сервер по умолчанию не меняется (если был)
        apply(items)
        awgctl.audit("SERVER %s %s %s:%d fp=%s key=%s" % ("UPDATE" if existing else "ADD", tkey, host,
                                                          port, fp, "added" if key_added else "present"))
        return {"tunnel": t, "fingerprint": fp, "key_type": conn.key_type, "port": lport,
                "peers": len(sc.peers), "key_added": key_added, "updated": bool(existing)}
    except Exception as e:
        # откат всего, что успели поставить, — тем же одноразовым подключением
        for cmd in reversed(undo):
            try:
                conn.run(cmd)
            except Exception:
                pass
        try:
            if kh_backup is not None:
                with open(kh_path, "w", encoding="utf-8") as f:
                    f.write(kh_backup)
            elif os.path.exists(kh_path) and not existing:
                os.remove(kh_path)
        except OSError:
            pass
        awgctl.audit("SERVER ADD FAILED %s: %s" % (host, str(e)[:200]))
        if isinstance(e, AwgError):
            raise
        raise AwgError("%s: %s" % (e.__class__.__name__, e))
    finally:
        conn.close()


def local_container_state(container: str = None) -> tuple[str, str]:
    """('running'|'stopped'|'absent'|'nodocker', подробности) для контейнера на ЭТОМ сервере."""
    import subprocess
    container = container or CONTAINER
    try:
        p = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", container],
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)
    except (OSError, subprocess.TimeoutExpired) as e:
        return "nodocker", str(e)[:150]
    out = p.stdout.decode("utf-8", "replace").strip()
    err = p.stderr.decode("utf-8", "replace").strip()
    if p.returncode == 0:
        return ("running" if out == "true" else "stopped"), ""
    if re.search(r"no such (object|container)", err, re.I):
        return "absent", ""
    return "nodocker", err[:150]


def add_local(name: str, flag: str = "", state_fn=None, key: str | None = None) -> dict:
    """Добавить в бот СЕБЯ: контейнер amnezia-awg2 на этом же сервере, через docker.sock,
    без SSH и пароля. Ключ — прежний awg2, если свободен. Возвращает {"tunnel","port","peers"}."""
    if local_server():
        raise AwgError("Локальный сервер уже в боте: %s" %
                       (awgctl.server_label(local_server()) or local_server().key))
    st, why = (state_fn or local_container_state)(CONTAINER)
    if st == "nodocker":
        raise AwgError("Бот не достаёт до docker на этом сервере (%s). Нужен проброшенный "
                       "/var/run/docker.sock." % (why or "docker недоступен"))
    if st == "absent":
        raise AwgError("На этом сервере нет контейнера <code>%s</code> — AmneziaWG здесь не установлен. "
                       "Сначала поставь его приложением AmneziaVPN, потом добавь сервер снова." % CONTAINER)
    if st == "stopped":
        raise AwgError("Контейнер <code>%s</code> на этом сервере не запущен. Запусти его "
                       "(<code>docker start %s</code>) и повтори." % (CONTAINER, CONTAINER))
    name = (name or "").strip()[:32] or "Основной"
    tkey = LOCAL_KEY if LOCAL_KEY not in TUNNELS else (key or "local")
    host = SELF_IP or MAIN_IP or ""
    t = Tunnel(key=tkey, container=CONTAINER, iface="awg0", conf=CONF, tool="awg", port=0,
               obfuscated=True, vpn_container=CONTAINER, vpn_proto="awg", title="",
               server=name, flag=(flag or "").strip()[:8], host=host, ssh="", moved_at=0,
               vpn_desc="VPN %s" % name)
    try:
        conf_text, _, _ = awgctl.dexec(CONTAINER, "cat %s" % CONF)
    except (AwgError, OSError) as e:
        raise AwgError("Не прочитал %s в контейнере: %s" % (CONF, str(e)[:150]))
    sc = awgctl.parse_conf(conf_text)
    try:
        lport = int(sc.params.get("ListenPort", ""))
    except ValueError:
        raise AwgError("В awg0.conf нет ListenPort")
    ver = awgctl.protocol_version_for(t, {k: sc.params[k] for k in awgctl.AWG_PARAM_ORDER
                                         if k in sc.params}) or "2"
    t = dataclasses.replace(t, port=lport, title="AmneziaWG %s · порт %d" % (ver, lport))
    cur = load_servers() or list(TUNNELS.values())
    items = [o for o in cur if o.key != tkey] + [t]
    save_servers(items)                       # default остаётся прежним; если его не было — первый
    apply(items)
    awgctl.audit("SERVER ADD LOCAL %s port=%d" % (tkey, lport))
    return {"tunnel": t, "port": lport, "peers": len(sc.peers)}


# --------------------------------------------------------------------------
# удаление
# --------------------------------------------------------------------------

def archive_state(state: dict, tkey: str, keep: bool = True) -> str | None:
    """Снять с бота всё, что он помнит про сервер, и сложить в архив.
    Возвращает путь архива. state — STATE бота (правится на месте).
    keep=False — записи удаляются насовсем, архива нет (сервер снесён вместе с Amnezia)."""
    t = TUNNELS[tkey]
    clients = {p: r for p, r in state.get("clients", {}).items() if r.get("tunnel") == tkey}
    disabled = awgctl.load_disabled()
    seen = awgctl.load_lastseen()
    mon_path = monitor_state_file(tkey)
    mon = None
    if os.path.exists(mon_path):
        try:
            with open(mon_path, encoding="utf-8") as f:
                mon = json.load(f)
        except (OSError, ValueError):
            mon = None
    data = {"key": tkey, "host": t.host, "at": time.time(), "tunnel": tunnel_to_dict(t),
            "clients": clients, "disabled": disabled.get(tkey, {}),
            "lastseen": seen.get(tkey, {}), "monitor": mon}
    path = None
    if keep:
        path = os.path.join(removed_dir(), "%s-%s.json" % (t.host or tkey, time.strftime("%Y%m%d-%H%M%S")))
        _write_json(path, data)
    for p in clients:
        state["clients"].pop(p, None)
    if disabled.pop(tkey, None) is not None:
        awgctl._save_disabled(disabled)
    if seen.pop(tkey, None) is not None:
        tmp = awgctl.LASTSEEN_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(seen, f, ensure_ascii=False, indent=1, sort_keys=True)
        os.replace(tmp, awgctl.LASTSEEN_PATH)
    if os.path.exists(mon_path):
        os.remove(mon_path)
    return path


def find_archive(host: str) -> tuple[str, dict] | None:
    files = sorted(glob.glob(os.path.join(removed_dir(), "%s-*.json" % host)))
    if not files:
        return None
    with open(files[-1], encoding="utf-8") as f:
        return files[-1], json.load(f)


def restore_state(state: dict, path: str, data: dict) -> int:
    """Вернуть записи бота о клиентах сервера, добавленного заново."""
    tkey = data["key"]
    state.setdefault("clients", {}).update(data.get("clients") or {})
    if data.get("disabled"):
        d = awgctl.load_disabled()
        d.setdefault(tkey, {}).update(data["disabled"])
        awgctl._save_disabled(d)
    if data.get("lastseen"):
        seen = awgctl.load_lastseen()
        seen.setdefault(tkey, {}).update(data["lastseen"])
        tmp = awgctl.LASTSEEN_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(seen, f, ensure_ascii=False, indent=1, sort_keys=True)
        os.replace(tmp, awgctl.LASTSEEN_PATH)
    os.replace(path, path[:-5] + ".restored.json")
    return len(data.get("clients") or {})


def _revoke_key(t: Tunnel) -> tuple[bool, str]:
    """Попросить обёртку убрать ключ бота из authorized_keys. Best effort."""
    try:
        key_b64 = bot_pubkey().split()[1]
        out, _, _ = awgctl.rexec(t, "revoke " + key_b64)
        if "revoked" in out:
            return True, ""
        return False, out.strip()[:200] or "ключ не найден"
    except AwgError as e:
        return False, str(e)[:200]


_REMOVED: dict[str, float] = {}      # ключ → когда сервер убран; мониторинг по нему не пишет
_LOCK = threading.Lock()


def removed_since(tkey: str, ts: float) -> bool:
    """Сервер убран уже после момента ts (мониторинг начал такт раньше)."""
    return _REMOVED.get(tkey, 0) >= ts


def monitor_state_file(tkey: str) -> str:
    """Файл состояния мониторинга сервера. У основного сервера он прежний."""
    if tkey == LOCAL_KEY:
        return os.path.join(awgctl.BASE, "monitor_state.json")
    return os.path.join(awgctl.BASE, "monitor_state.%s.json" % tkey)


def is_last(tkey: str) -> bool:
    return len(TUNNELS) <= 1 and tkey in TUNNELS


def check_removable(tkey: str) -> Tunnel:
    t = TUNNELS.get(tkey)
    if not t:
        raise AwgError("Такого сервера нет")
    if is_last(tkey):
        raise AwgError("Это последний сервер — убрать его нельзя: боту должно быть чем управлять")
    return t


def _drop_server(tkey: str, t: Tunnel) -> str:
    """Убрать сервер из списка и файлов. Возвращает ключ нового сервера по умолчанию
    (прежний, если убран не он; иначе первый из оставшихся)."""
    with _LOCK:
        _REMOVED[tkey] = time.time()
        was_default = awgctl.default_key() == tkey
        items = [o for o in (load_servers() or list(TUNNELS.values())) if o.key != tkey]
        new_default = pick_default(items, "" if was_default else awgctl.default_key())
        save_servers(items, new_default)
        apply(items, new_default)
        kh = os.path.join(awgctl.SSH_DIR, t.known_hosts) if t.known_hosts else ""
        if kh and os.path.exists(kh):
            os.remove(kh)
        mon = monitor_state_file(tkey)          # мониторинг сервера останавливается совсем
        for f in (mon, mon + ".tmp"):
            if os.path.exists(f):
                os.remove(f)
    return new_default


def remove_server(state: dict, tkey: str) -> dict:
    """Убрать сервер из бота. Пиров на сервере не трогает. Ключ бота отзывается
    (через обёртку, best effort); записи бота уходят в архив. Локальный сервер
    (где сам бот) убирается так же, только без ключа: бот продолжает работать."""
    t = check_removable(tkey)
    local = not t.ssh
    revoked, revoke_err = (True, "") if local else _revoke_key(t)
    archive = archive_state(state, tkey)
    new_default = _drop_server(tkey, t)
    awgctl.audit("SERVER REMOVE %s %s local=%s revoked=%s default=%s" % (
        tkey, t.host or "local", local, revoked, new_default))
    return {"tunnel": t, "revoked": revoked, "revoke_error": revoke_err, "archive": archive,
            "local": local, "default": new_default}


# --------------------------------------------------------------------------
# снос Amnezia с сервера
# --------------------------------------------------------------------------

UNINSTALL_TIMEOUT = 240          # остановка контейнера + удаление образа/каталогов
STEP_RE = re.compile(r"^STEP (\S+) (OK|SKIP|KEEP|FAIL)(?: (.*))?$")
PLAN_RE = re.compile(r"^PLAN (\S+)(?: (.*))?$")


class OldWrapper(AwgError):
    """На сервере обёртка без операции uninstall-amnezia."""


def _wrapper_denied(rc: int, err: str) -> bool:
    return rc == 126 or "denied" in (err or "")


def _wrapper_op(t: Tunnel, op: str, timeout: int | None = None):
    """Операция обёртки: на удалённом сервере — по SSH, на этом — одноразовым
    помощником из образа бота. Возвращает (stdout, stderr, rc), без исключения на rc≠0."""
    if t.ssh:
        return awgctl.rexec(t, op, check=False, timeout=timeout)
    return awgctl.local_wrapper_run(op, timeout=timeout or 240)


def uninstall_plan(tkey: str) -> dict:
    """Что снесётся на сервере (только чтение). OldWrapper — обёртка старая."""
    t = check_removable(tkey)
    out, err, rc = _wrapper_op(t, "uninstall-amnezia-plan")
    if _wrapper_denied(rc, err):
        raise OldWrapper("обёртка на сервере старая")
    if rc != 0:
        raise AwgError("план не получен: %s" % (err.strip() or out.strip() or "rc=%d" % rc)[:200])
    plan = {"container": "", "image": "", "images": [], "ports": [], "dirs": [], "keep": [], "networks": [], "error": ""}
    for ln in out.splitlines():
        m = PLAN_RE.match(ln)
        if not m:
            continue
        kind, val = m.group(1), (m.group(2) or "")
        if kind in ("container", "image", "error"):
            plan[kind] = val
        elif kind == "image-extra":
            plan["images"].append(val)
        elif kind == "port":
            plan["ports"].append(val)
        elif kind == "dir":
            plan["dirs"].append(val)
        elif kind == "network":
            plan["networks"].append(val)
        elif kind == "keep":
            plan["keep"].append(val)
    if plan["error"]:
        raise AwgError("на сервере: %s" % plan["error"])
    return plan


def drop_archives(host: str) -> int:
    """Старые архивы сервера (после «только отключить») больше не восстанавливаются."""
    n = 0
    for f in glob.glob(os.path.join(removed_dir(), "%s-*.json" % host)):
        os.replace(f, f + ".deleted")
        n += 1
    return n


def uninstall_amnezia(state: dict, tkey: str) -> dict:
    """Снести Amnezia на сервере и убрать сервер из бота вместе с его клиентами.

    Порядок: сначала uninstall-amnezia (ключ бота ещё действует), потом отзыв
    ключа. Если контейнер снести не удалось — сервер остаётся в боте целиком, чтобы
    можно было повторить. Иначе сервер уходит из бота, записи клиентов удаляются
    насовсем (архива нет — повторное добавление IP их не вернёт).

    Возвращает {"tunnel", "steps": [(имя, статус, подробности)], "removed", "revoked",
    "revoke_error", "remaining": [строки], "deleted_clients"}."""
    t = check_removable(tkey)
    local = not t.ssh
    out, err, rc = _wrapper_op(t, "uninstall-amnezia", timeout=UNINSTALL_TIMEOUT)
    if _wrapper_denied(rc, err):
        raise OldWrapper("обёртка на сервере старая")
    steps = []
    for ln in out.splitlines():
        m = STEP_RE.match(ln)
        if m:
            steps.append((m.group(1), m.group(2), m.group(3) or ""))
    if not steps:
        raise AwgError("Сервер ответил непонятно (rc=%d): %s" % (rc, (err.strip() or out.strip())[:200]))
    container_gone = any(n == "container" and st in ("OK", "SKIP") for n, st, _ in steps)
    remaining = ["%s — %s" % (n, d) for n, st, d in steps if st in ("FAIL", "KEEP")]
    res = {"tunnel": t, "steps": steps, "removed": container_gone, "revoked": local,
           "revoke_error": "", "remaining": remaining, "deleted_clients": 0, "local": local,
           "default": awgctl.default_key()}
    if not container_gone:
        awgctl.audit("SERVER UNINSTALL %s %s FAILED container steps=%s" % (
            tkey, t.host, ",".join("%s:%s" % (n, st) for n, st, _ in steps)))
        return res
    res["deleted_clients"] = sum(1 for r in state.get("clients", {}).values() if r.get("tunnel") == tkey)
    if not local:
        res["revoked"], res["revoke_error"] = _revoke_key(t)
    archive_state(state, tkey, keep=False)
    drop_archives(t.host or tkey)
    res["default"] = _drop_server(tkey, t)
    awgctl.audit("SERVER UNINSTALL %s %s local=%s clients_deleted=%d revoked=%s default=%s steps=%s" % (
        tkey, t.host or "local", local, res["deleted_clients"], res["revoked"], res["default"],
        ",".join("%s:%s" % (n, st) for n, st, _ in steps)))
    return res
