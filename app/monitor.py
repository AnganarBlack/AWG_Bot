# -*- coding: utf-8 -*-
"""Мониторинг туннеля Amnezia: локальный docker/awg и проверка из РФ.

Локально (раз в ~60 с): контейнер amnezia-awg2 запущен, счётчик рестартов,
интерфейс awg0 поднят, ListenPort на месте.

Из России (раз в ~15 мин): check-host.net check-udp на HOST:46102 только с
российских нод. Это НЕ рукопожатие AWG — см. classify_udp_result. При
DisableCookies=on сервер намеренно молчит на посторонний UDP, поэтому
таймаут / «open or filtered» сами по себе не считаются аварией. Тревога
только при жёстких отказах (connection refused, network unreachable и т.п.)
на большинстве (или всех) нодах два замера подряд.

Дополнительно check-ping и check-tcp (обычно SSH-порт) показывают, достучались
ли ноды до самого IP. Тревога «недоступен из РФ» — только когда НИ ОДНА нода
не достучалась (ни ICMP, ни TCP) и при этом есть достаточно завершённых ответов
(не меньше трёх, или всех запрошенных, если их меньше) два замера подряд.
Одна-две ноды с таймаутом при живом ответе других — это маршрут этой ноды
(fail2ban/MaxStartups/сеть), а не блокировка адреса; неполный ответ API тоже
не считается отказом большинства.

Оповещения — по смене состояния, без спама. Recovery содержит длительность
простоя. Интервалы, ноды и порог задаются в конфиге (меню бота).
"""
from __future__ import annotations

import json
import logging
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field, asdict
from typing import Any, Callable

DEFAULT_CONTAINER = "amnezia-awg2"
DEFAULT_IFACE = "awg0"
DEFAULT_TOOL = "awg"
DEFAULT_LOCAL_INTERVAL = 60
DEFAULT_RU_INTERVAL = 15 * 60
DEFAULT_RU_NODES = (
    "ru1.node.check-host.net",
    "ru2.node.check-host.net",
    "ru3.node.check-host.net",
    "ru4.node.check-host.net",
    "ru5.node.check-host.net",
)
MIN_RU_SAMPLE = 3               # меньше завершённых ответов — не делаем вывода о блокировке
DEFAULT_RU_THRESHOLD = "most"   # "most" | "all"
DEFAULT_RU_CONSECUTIVE = 2
CHECK_HOST = "https://check-host.net"
HTTP_HEADERS = {
    "Accept": "application/json",
    "User-Agent": "awgbot-monitor/1.0",
}

# Что считаем жёстким отказом UDP (не «сервер молчит», а «сеть/порт мёртв»).
# Только сетевой отказ цели. Ошибки API (limit_exceeded) — unknown, не тревога.
_HARD_FAIL_RE = re.compile(
    r"connection refused|network is unreachable|no route to host|"
    r"network is down|host unreachable|address family",
    re.I,
)


def default_config() -> dict:
    return {
        "local_enabled": True,
        "ru_enabled": True,
        "local_interval_sec": DEFAULT_LOCAL_INTERVAL,
        "ru_interval_sec": DEFAULT_RU_INTERVAL,
        "ru_nodes": list(DEFAULT_RU_NODES),   # пустой список = все ноды «ru» с API
        "ru_threshold": DEFAULT_RU_THRESHOLD,
        "ru_consecutive": DEFAULT_RU_CONSECUTIVE,
        "container": DEFAULT_CONTAINER,
        "iface": DEFAULT_IFACE,
        "expected_port": 46102,
        # TCP-проверка из РФ на SSH-порт сервера: UDP-проба к AWG при DisableCookies
        # всегда «молчит», по ней блокировку IP не отличить от здорового сервера
        "ru_tcp_enabled": True,
    }


def merge_config(raw: dict | None) -> dict:
    cfg = default_config()
    if raw:
        cfg.update({k: raw[k] for k in raw if k in cfg})
    # нормализация
    cfg["local_interval_sec"] = max(15, int(cfg["local_interval_sec"]))
    cfg["ru_interval_sec"] = max(60, int(cfg["ru_interval_sec"]))
    cfg["ru_consecutive"] = max(1, int(cfg["ru_consecutive"]))
    if cfg["ru_threshold"] not in ("most", "all"):
        cfg["ru_threshold"] = "most"
    cfg["expected_port"] = int(cfg["expected_port"] or 46102)
    if not isinstance(cfg["ru_nodes"], list):
        cfg["ru_nodes"] = list(DEFAULT_RU_NODES)
    return cfg


# --------------------------------------------------------------------------
# локальная проверка
# --------------------------------------------------------------------------

_DUMP_LINE = re.compile(
    r"^(goroutine\b|runtime:|stack:|SIGABRT|SIGSEGV|PC=|fatal error|panic:|created by |"
    r"Traceback|File \"|\^ |[0-9a-f]{8,}:|"
    r"(r[a-z0-9]{1,3}|e?flags|[cdefgs]s)\s+0x[0-9a-f]+\s*$)",
    re.I)


def first_error_line(text: str, limit: int = 160) -> str:
    """Первая осмысленная строка вывода команды: без пустых, без стека и дампа
    регистров (у упавшего docker-клиента хвост вывода — это `gs 0x0`)."""
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or _DUMP_LINE.match(line):
            continue
        return line[:limit]
    return ""


# «контейнера нет» — только когда docker так и сказал; любой другой отказ inspect
# (нет процессов/памяти, демон не отвечает, docker упал) — это сбой самой проверки
_NO_CONTAINER = re.compile(r"no such (object|container)|container .*not found|"
                           r"(object|container) .*not found", re.I)
# интерфейса нет — только когда awg так и сказал
_NO_IFACE = re.compile(r"no such device|unable to access interface|does not exist|"
                       r"no such file|not found", re.I)


@dataclass
class LocalSnapshot:
    container_exists: bool = False
    running: bool = False
    status: str = ""
    restart_count: int = 0
    iface_up: bool = False
    listen_port: int | None = None
    error: str = ""
    unreachable: bool = False     # удалённый сервер не ответил по SSH
    check_failed: bool = False    # сама проверка не отработала (нет процессов, docker упал…)

    @property
    def health(self) -> str:
        """Одно слово для стейт-машины: ok / unreachable / missing / stopped / iface_down / bad_port."""
        if self.unreachable:
            return "unreachable"
        if self.check_failed:
            return "check_failed"
        if self.error and not self.container_exists:
            return "missing"
        if not self.container_exists:
            return "missing"
        if not self.running:
            return "stopped"
        if not self.iface_up:
            return "iface_down"
        return "ok"


def parse_inspect_status(inspect: dict) -> tuple[bool, str, int]:
    state = inspect.get("State") or {}
    running = bool(state.get("Running"))
    status = str(state.get("Status") or ("running" if running else "unknown"))
    restarts = int(state.get("RestartCount") or 0)
    return running, status, restarts


def parse_awg_show(text: str, iface: str = DEFAULT_IFACE) -> tuple[bool, int | None]:
    if not text or "interface:" not in text:
        return False, None
    # первый интерфейс в выводе
    m_if = re.search(r"(?m)^interface:\s+(\S+)", text)
    if not m_if or m_if.group(1) != iface:
        # иногда awg show <iface> всё равно печатает это имя
        if ("interface: " + iface) not in text:
            return False, None
    port = None
    m_port = re.search(r"(?m)^\s*listening port:\s+(\d+)", text)
    if m_port:
        port = int(m_port.group(1))
    return True, port


def probe_local(runner: Callable, cfg: dict) -> LocalSnapshot:
    """runner(argv: list[str]) -> (stdout, stderr, returncode). Без исключений наружу."""
    name = cfg["container"]
    snap = LocalSnapshot()
    out, err, rc = runner(["docker", "inspect", name])
    if rc != 0:
        raw = (err or out or "inspect failed")
        snap.error = first_error_line(raw) or "inspect failed"
        if "SERVER_UNREACHABLE" in (err or ""):
            snap.unreachable = True
            snap.error = snap.error.replace("SERVER_UNREACHABLE", "").strip()
            return snap
        if "CHECK_FAILED" in (err or ""):
            snap.check_failed = True
            snap.error = snap.error.replace("CHECK_FAILED", "").strip()
            return snap
        if _NO_CONTAINER.search(raw):
            # «No such object» — контейнера действительно нет
            snap.container_exists = False
        else:
            snap.check_failed = True
        return snap
    try:
        data = json.loads(out)
        inspect = data[0] if isinstance(data, list) else data
    except (ValueError, IndexError, TypeError) as e:
        snap.error = "inspect json: %s" % e
        snap.check_failed = True
        return snap
    snap.container_exists = True
    snap.running, snap.status, snap.restart_count = parse_inspect_status(inspect)
    if not snap.running:
        return snap
    cmd = ["docker", "exec", name, cfg.get("tool") or DEFAULT_TOOL,
           "show", cfg.get("iface") or DEFAULT_IFACE]
    out, err, rc = runner(cmd)
    if rc != 0:
        raw = (err or out or "awg show failed")
        snap.error = first_error_line(raw) or "awg show failed"
        snap.iface_up = False
        if not _NO_IFACE.search(raw):
            # awg не ответил по-человечески (docker exec не запустился и т. п.)
            snap.check_failed = True
        return snap
    snap.iface_up, snap.listen_port = parse_awg_show(out, cfg.get("iface") or DEFAULT_IFACE)
    expected = int(cfg.get("expected_port") or 0)
    if snap.iface_up and expected and snap.listen_port and snap.listen_port != expected:
        # интерфейс жив, но порт другой — это отдельное здоровье
        snap.error = "listen port %s, ждали %s" % (snap.listen_port, expected)
    return snap


def local_health(snap: LocalSnapshot, expected_port: int) -> str:
    h = snap.health
    if h == "ok" and expected_port and snap.listen_port not in (None, expected_port):
        return "bad_port"
    return h


# --------------------------------------------------------------------------
# check-host.net
# --------------------------------------------------------------------------

def classify_udp_result(node_payload: Any) -> str:
    """ok_or_silent | hard_fail | unknown.

    Типичный успешный-на-вид ответ UDP к молчащему сервису:
    ``[{"address": "1.2.3.4", "timeout": 1}]`` — «open or filtered».
    Для AWG с DisableCookies это ожидаемо и НЕ авария.
    """
    if node_payload is None:
        return "unknown"          # нода ещё считает или ответ потерян
    if isinstance(node_payload, dict) and node_payload.get("error"):
        err = str(node_payload.get("error"))
        return "hard_fail" if _HARD_FAIL_RE.search(err) else "unknown"
    # список попыток
    items = node_payload if isinstance(node_payload, list) else [node_payload]
    if not items:
        return "unknown"
    # если хоть одна попытка — жёсткая ошибка
    texts = []
    for it in items:
        if it is None:
            continue
        if isinstance(it, dict):
            if it.get("error"):
                texts.append(str(it["error"]))
            # timeout + address — обычное молчание UDP
            if "timeout" in it and not it.get("error"):
                continue
            # редкий случай: явное время ответа — пакет куда-то ушёл/вернулся
            if "time" in it or "address" in it:
                continue
        else:
            texts.append(str(it))
    if any(_HARD_FAIL_RE.search(t) for t in texts):
        return "hard_fail"
    # пустые тексты ошибок и timeout/address → молчание или «как будто открыто»
    return "ok_or_silent"


def ru_hard_fail(results: dict[str, Any], threshold: str = "most") -> bool:
    """True, если по порогу (most/all) ноды дали жёсткий отказ.

    Ноды со статусом unknown не входят в знаменатель «большинства», чтобы
    одноразовый сбой API не поднимал тревогу. Если классифицировать некого —
    это не авария.
    """
    classes = [classify_udp_result(v) for v in results.values()]
    known = [c for c in classes if c != "unknown"]
    if not known:
        return False
    fails = sum(1 for c in known if c == "hard_fail")
    if threshold == "all":
        # все участвовавшие ноды, и хотя бы одна известная
        return fails == len(known) and fails > 0
    # most: строго больше половины известных
    return fails * 2 > len(known)


_TCP_BLOCK_RE = re.compile(r"timed out|timeout|refused|unreachable|no route|reset", re.I)


def classify_tcp_result(node_payload: Any) -> str:
    """ok | blocked | unknown для ответа check-tcp одной ноды.

    ``[{"address": "1.2.3.4", "time": 0.04}]`` — соединились; ``[{"error": "Connection
    timed out"}]`` — IP/порт с этой ноды не достучаться. Нет ответа или API-ошибка — unknown."""
    if node_payload is None:
        return "unknown"
    items = node_payload if isinstance(node_payload, list) else [node_payload]
    ok = blocked = False
    for it in items:
        if not isinstance(it, dict):
            continue
        if it.get("error"):
            if _TCP_BLOCK_RE.search(str(it["error"])):
                blocked = True
        elif "time" in it:
            ok = True
    if ok:
        return "ok"
    return "blocked" if blocked else "unknown"


def classify_ping_result(node_payload: Any) -> str:
    """ok | blocked | unknown для ответа check-ping одной ноды.

    Формат check-host: ``[[['OK', rtt, ip], ['TIMEOUT', 3.0], ...]]``. Достаточно
    одного OK. Все TIMEOUT — blocked. Нет данных / ошибка API — unknown."""
    if node_payload is None:
        return "unknown"
    if isinstance(node_payload, dict):
        if node_payload.get("error"):
            if _TCP_BLOCK_RE.search(str(node_payload["error"])):
                return "blocked"
            return "unknown"
        return "unknown"
    probes = node_payload
    if isinstance(node_payload, list) and node_payload and isinstance(node_payload[0], list):
        first = node_payload[0]
        if first and isinstance(first[0], list):
            probes = first
    if not isinstance(probes, list) or not probes:
        return "unknown"
    saw_ok = saw_fail = False
    for it in probes:
        if not isinstance(it, (list, tuple)) or not it:
            continue
        st = str(it[0]).upper()
        if st == "OK":
            saw_ok = True
        elif st in ("TIMEOUT", "TIMEOUT_FILTERED", "MALFORMED"):
            saw_fail = True
    if saw_ok:
        return "ok"
    return "blocked" if saw_fail else "unknown"


def node_reaches(tcp_payload: Any = None, ping_payload: Any = None) -> str:
    """ok, если нода достучалась хоть одним способом; blocked — оба известные отказали
    (или один отказал, а второго нет); иначе unknown."""
    tcp = classify_tcp_result(tcp_payload) if tcp_payload is not None else "unknown"
    # tcp_payload None vs missing: classify_tcp_result(None) is unknown; if the key
    # exists with None, same. If ping_payload is provided as None, unknown.
    ping = classify_ping_result(ping_payload) if ping_payload is not None else "unknown"
    if tcp == "ok" or ping == "ok":
        return "ok"
    if tcp == "blocked" or ping == "blocked":
        return "blocked"
    return "unknown"


def ru_ip_blocked(tcp: dict[str, Any] | None = None,
                  ping: dict[str, Any] | None = None,
                  threshold: str = "most") -> bool:
    """Адрес недоступен из РФ: ни одна нода не достучалась, и отказов достаточно.

    Один успешный TCP или ping с любой ноды снимает тревогу: значит IP из России
    достижим, а таймауты остальных — их маршрут (или фильтр SSH/ICMP). Неполные
    ответы (None, ошибка API) в счёт большинства не идут; вывода нет, пока нет
    хотя бы MIN_RU_SAMPLE завершённых ответов (или всех запрошенных, если нод меньше).
    """
    names = set(tcp or {}) | set(ping or {})
    if not names:
        return False
    classes = [node_reaches((tcp or {}).get(n), (ping or {}).get(n)) for n in names]
    oks = sum(1 for c in classes if c == "ok")
    fails = sum(1 for c in classes if c == "blocked")
    known = oks + fails
    if oks:
        return False
    need = min(MIN_RU_SAMPLE, len(names))
    if known < need:
        return False
    if threshold == "all":
        return fails == known and fails > 0
    return fails * 2 > known


def tcp_blocked(results: dict[str, Any] | None, threshold: str = "most") -> bool:
    """Совместимость: только check-tcp, с теми же правилами, что ru_ip_blocked."""
    return ru_ip_blocked(tcp=results, ping=None, threshold=threshold)


def ru_ip_inconclusive(tcp: dict[str, Any] | None, ping: dict[str, Any] | None) -> bool:
    """Нельзя судить: нет успехов, но и готовых отказов меньше минимума."""
    names = set(tcp or {}) | set(ping or {})
    if not names:
        return True
    classes = [node_reaches((tcp or {}).get(n), (ping or {}).get(n)) for n in names]
    if any(c == "ok" for c in classes):
        return False
    known = sum(1 for c in classes if c != "unknown")
    return known < min(MIN_RU_SAMPLE, len(names))


def list_ru_nodes(http_get: Callable[[str], Any] | None = None) -> list[str]:
    getter = http_get or http_get_json
    data = getter(CHECK_HOST + "/nodes/hosts")
    nodes = (data or {}).get("nodes") or {}
    out = []
    for name, info in nodes.items():
        loc = info.get("location") if isinstance(info, dict) else info
        cc = ""
        if isinstance(loc, (list, tuple)) and loc:
            cc = str(loc[0]).lower()
        if cc == "ru":
            out.append(name)
    return sorted(out)


def start_check(kind: str, target: str, nodes: list[str],
                http_get: Callable[[str], Any] | None = None) -> dict:
    getter = http_get or http_get_json
    q = [("host", target)]
    for n in nodes:
        q.append(("node", n))
    return getter(CHECK_HOST + "/check-%s?" % kind + urllib.parse.urlencode(q))


def start_udp_check(host: str, port: int, nodes: list[str],
                    http_get: Callable[[str], Any] | None = None) -> dict:
    return start_check("udp", "%s:%d" % (host, port), nodes, http_get)


def fetch_check_result(request_id: str,
                       http_get: Callable[[str], Any] | None = None) -> dict:
    getter = http_get or http_get_json
    return getter(CHECK_HOST + "/check-result/" + urllib.parse.quote(request_id))


def http_get_json(url: str, timeout: int = 20) -> Any:
    req = urllib.request.Request(url, headers=HTTP_HEADERS)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def resolve_ru_nodes(cfg: dict, http_get: Callable[[str], Any] | None = None) -> list[str]:
    nodes = list(cfg.get("ru_nodes") or [])
    if nodes:
        return nodes
    return list_ru_nodes(http_get)


# --------------------------------------------------------------------------
# стейт-машина оповещений
# --------------------------------------------------------------------------

@dataclass
class Alert:
    key: str                    # "local" | "ru" | "restart"
    kind: str                   # "fail" | "recover" | "event"
    text: str
    edit_message_id: int | None = None
    downtime_sec: int | None = None


@dataclass
class Runtime:
    local_health: str = "ok"
    local_since: float | None = None
    local_msg_id: int | None = None
    last_restart_count: int | None = None
    last_local_ts: float = 0.0
    ru_alarm: bool = False
    ru_fail_streak: int = 0
    ru_since: float | None = None
    ru_msg_id: int | None = None
    last_ru_ts: float = 0.0
    last_ru_results: dict = field(default_factory=dict)
    last_tcp_results: dict = field(default_factory=dict)
    last_ping_results: dict = field(default_factory=dict)
    ru_cause: str = ""                  # "udp" | "tcp": чем вызвана тревога из РФ
    local_unreach_streak: int = 0       # подряд неответов по SSH; тревога со второго
    # сам check-host не отвечает (HTTP 500 и т. п.) — отдельная тревога «проверка не работает»
    ru_api_fail_streak: int = 0
    ru_api_since: float | None = None
    ru_api_alarm: bool = False
    ru_api_msg_id: int | None = None
    ru_api_error: str = ""

    def to_json(self) -> dict:
        return asdict(self)

    @classmethod
    def from_json(cls, raw: dict | None) -> "Runtime":
        if not raw:
            return cls()
        known = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        return cls(**{k: raw[k] for k in raw if k in known})


def human_duration(seconds: int) -> str:
    seconds = max(0, int(seconds))
    if seconds < 90:
        return "%d с" % seconds
    minutes = seconds // 60
    if minutes < 60:
        return "%d мин" % minutes
    hours, minutes = divmod(minutes, 60)
    if hours < 24:
        return "%d ч %d мин" % (hours, minutes) if minutes else "%d ч" % hours
    days, hours = divmod(hours, 24)
    return "%d дн %d ч" % (days, hours) if hours else "%d дн" % days


_LOCAL_FAIL_TEXT = {
    "unreachable": "сервер не отвечает по SSH — состояние туннеля неизвестно",
    "missing": "контейнер {container} не найден",
    "stopped": "контейнер {container} не запущен ({status})",
    "iface_down": "контейнер {container} запущен, но интерфейс {iface} не поднят",
    "bad_port": "интерфейс {iface} слушает порт {port}, ожидали {expected}",
    "check_failed": ("не удалось проверить туннель — сама проверка не отработала; "
                     "это не значит, что контейнер {container} пропал"),
}


def format_local_fail(health: str, snap: LocalSnapshot, cfg: dict) -> str:
    tmpl = _LOCAL_FAIL_TEXT.get(health, "неисправность туннеля (%s)" % health)
    body = tmpl.format(
        container=cfg["container"],
        iface=cfg.get("iface") or DEFAULT_IFACE,
        status=snap.status or "не запущен",
        port=snap.listen_port,
        expected=cfg.get("expected_port"),
    )
    extra = ("\n<code>%s</code>" % _esc_plain(first_error_line(snap.error))) if snap.error else ""
    return "🚨 <b>Туннель Amnezia%s</b>\n%s%s" % (_srv(cfg), body, extra)


def format_local_recover(downtime: int, snap: LocalSnapshot, cfg: dict) -> str:
    port = snap.listen_port or cfg.get("expected_port")
    return ("✅ <b>Туннель Amnezia%s снова в порядке</b>\n" % _srv(cfg) +
            "Простой: %s.\nИнтерфейс %s поднят, порт %s, рестартов: %s."
            % (human_duration(downtime), cfg.get("iface") or DEFAULT_IFACE,
               port, snap.restart_count))


def format_restart_event(prev: int, snap: LocalSnapshot, cfg: dict) -> str:
    return ("⚠️ <b>Контейнер %s%s перезапустился</b>\n" % (cfg["container"], _srv(cfg)) +
            "Счётчик рестартов: %s → %s.\n"
            "Сейчас: %s, интерфейс %s, порт %s."
            % (prev, snap.restart_count,
               "запущен" if snap.running else "не запущен",
               "поднят" if snap.iface_up else "лежит",
               snap.listen_port or "—"))


def format_ru_fail(results: dict, cfg: dict, host: str) -> str:
    fails = []
    for node, payload in results.items():
        if classify_udp_result(payload) == "hard_fail":
            fails.append("• %s — %s" % (node.split(".")[0], _short_result(payload)))
    threshold = "все" if cfg.get("ru_threshold") == "all" else "большинство"
    return (
        ("🚨 <b>Проверка из РФ: туннель%s не отвечает</b>\n" % _srv(cfg)) +
        "check-udp <code>%s:%s</code>, порог — %s нод, %s замера подряд.\n"
        "%s\n\n"
        "Это не рукопожатие AWG, а сетевой отказ (ICMP/«connection refused»). "
        "Обычное молчание UDP при DisableCookies тревогу не вызывает."
        % (host, cfg.get("expected_port"), threshold,
           cfg.get("ru_consecutive") or 2, "\n".join(fails) or "нет подробностей")
    )


def format_ru_recover(downtime: int, host: str, cfg: dict) -> str:
    return ("✅ <b>Проверка из РФ%s снова проходит</b>\n" % _srv(cfg) +
            "Простой: %s.\n<code>%s:%s</code> — жёстких отказов с российских нод нет."
            % (human_duration(downtime), host, cfg.get("expected_port")))


def _srv(cfg: dict) -> str:
    """« · 🇱🇻 Рига» в заголовке оповещения, когда серверов несколько."""
    name = (cfg or {}).get("server") or ""
    return (" · " + _esc_plain(name)) if name else ""


def _short_result(payload: Any) -> str:
    if payload is None:
        return "нет ответа"
    if isinstance(payload, list) and payload and isinstance(payload[0], dict):
        if payload[0].get("error"):
            return str(payload[0]["error"])[:80]
        return json.dumps(payload[0], ensure_ascii=False)[:80]
    if isinstance(payload, dict):
        return str(payload.get("error") or payload)[:80]
    return str(payload)[:80]


def _esc_plain(s: str) -> str:
    return (s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def tick_local(now: float, cfg: dict, rt: Runtime, snap: LocalSnapshot) -> list[Alert]:
    alerts: list[Alert] = []
    health = local_health(snap, int(cfg.get("expected_port") or 0))
    prev = rt.local_health or "ok"

    if rt.last_restart_count is not None and snap.container_exists \
            and snap.restart_count > rt.last_restart_count:
        alerts.append(Alert(
            key="restart", kind="event",
            text=format_restart_event(rt.last_restart_count, snap, cfg),
        ))
    if snap.container_exists:
        rt.last_restart_count = snap.restart_count

    if health in ("unreachable", "check_failed"):
        rt.local_unreach_streak += 1
        # один обрыв SSH (рестарт бота, краткий таймаут) — ещё не авария;
        # сбой самой проверки подтверждаем дольше: 3 такта подряд
        need = 2 if health == "unreachable" else 3
        if rt.local_unreach_streak < need and prev in ("ok", "unreachable"):
            health = "ok" if prev == "ok" else prev
    else:
        rt.local_unreach_streak = 0

    if health == "unreachable":
        # «сервер не отвечает по SSH» в чат не шлём: почти всегда ложное.
        # Если до этого была настоящая авария (stopped, missing, …) — её состояние
        # и сообщение сохраняем, обрыв SSH их не перекрывает.
        if prev in ("ok", "unreachable"):
            if prev == "ok":
                rt.local_since = now
            rt.local_health = "unreachable"
        if prev != "unreachable":
            logging.getLogger("awgbot").info(
                "мониторинг%s: сервер не отвечает по SSH (%s) — в чат не сообщаю, состояние: %s",
                _srv(cfg), first_error_line(snap.error) or "без подробностей", rt.local_health)
        rt.last_local_ts = now
        return alerts

    if prev == "unreachable" and health == "ok":
        # SSH снова отвечает после тихого обрыва: парного «снова в порядке» нет
        # (в том числе если "unreachable" осталось в сохранённом состоянии до обновления)
        rt.local_since = None
        rt.local_msg_id = None
    elif health != "ok" and prev in ("ok", "unreachable"):
        rt.local_since = now
        text = format_local_fail(health, snap, cfg)
        alerts.append(Alert(key="local", kind="fail", text=text))
    elif health != "ok" and prev != "ok" and health != prev:
        # смена одной аварии на другую — одно новое сообщение (не спам одного и того же)
        text = format_local_fail(health, snap, cfg)
        alerts.append(Alert(key="local", kind="fail", text=text,
                            edit_message_id=rt.local_msg_id))
    elif health == "ok" and prev != "ok":
        down = int(now - (rt.local_since or now))
        alerts.append(Alert(
            key="local", kind="recover",
            text=format_local_recover(down, snap, cfg),
            edit_message_id=rt.local_msg_id,
            downtime_sec=down,
        ))
        rt.local_since = None
        # msg_id сбросим, когда отправитель подтвердит
    rt.local_health = health
    rt.last_local_ts = now
    return alerts


RU_API_NEED_STREAK = 3          # подряд неудачных обращений к check-host
RU_API_NEED_SECONDS = 600       # и не меньше стольких секунд с первой неудачи


def format_ru_api_fail(err: str, cfg: dict, since_s: int) -> str:
    return ("⚠️ <b>Проверка из РФ не работает%s</b>\n"
            "check-host.net не отвечает уже %s: <code>%s</code>.\n"
            "Пока он недоступен, блокировку из России бот увидеть не может. "
            "Проверки повторяются сами; когда заработают — сообщу один раз."
            % (_srv(cfg), human_duration(since_s), _esc_plain(err)[:160]))


def format_ru_api_recover(downtime: int, cfg: dict) -> str:
    return ("✅ <b>Проверка из РФ%s снова работает</b>\nБыла недоступна: %s."
            % (_srv(cfg), human_duration(downtime)))


def tick_ru_api(now: float, cfg: dict, rt: Runtime, err: str) -> list[Alert]:
    """check-host не ответил. Тревога — только когда это тянется (стрик и время),
    одним сообщением; повторов нет, пока состояние не сменится."""
    alerts: list[Alert] = []
    if rt.ru_api_fail_streak == 0:
        rt.ru_api_since = now
    rt.ru_api_fail_streak += 1
    rt.ru_api_error = (err or "")[:200]
    since = int(now - (now if rt.ru_api_since is None else rt.ru_api_since))
    if (not rt.ru_api_alarm and rt.ru_api_fail_streak >= RU_API_NEED_STREAK
            and since >= RU_API_NEED_SECONDS):
        rt.ru_api_alarm = True
        alerts.append(Alert(key="ru_api", kind="fail", text=format_ru_api_fail(err, cfg, since)))
    return alerts


def _ru_api_ok(now: float, cfg: dict, rt: Runtime) -> list[Alert]:
    alerts: list[Alert] = []
    if rt.ru_api_alarm:
        down = int(now - (now if rt.ru_api_since is None else rt.ru_api_since))
        alerts.append(Alert(key="ru_api", kind="recover", text=format_ru_api_recover(down, cfg),
                            edit_message_id=rt.ru_api_msg_id, downtime_sec=down))
    rt.ru_api_alarm = False
    rt.ru_api_fail_streak = 0
    rt.ru_api_since = None
    rt.ru_api_error = ""
    return alerts


def format_tcp_fail(tcp: dict, cfg: dict, host: str, ping: dict | None = None) -> str:
    """Коротко: заголовок и отказы TCP по нодам. Пинг в текст не выводим
    (на решение о блокировке он по-прежнему влияет — см. ru_ip_blocked)."""
    fails = []
    for node, payload in (tcp or {}).items():
        if classify_tcp_result(payload) == "blocked":
            fails.append("• %s — %s" % (_esc_plain(node.split(".")[0]),
                                       _esc_plain(_short_result(payload))))
    head = "🚨 <b>Недоступен из РФ: %s%s</b>" % (host, _srv(cfg))
    return head + ("\n" + "\n".join(fails) if fails else "")


def _store_results(slot: dict, raw: dict | None) -> None:
    if raw is None:
        return
    slot.clear()
    slot.update({
        k: (v if isinstance(v, (dict, list, str, int, type(None))) else str(v))
        for k, v in raw.items()
    })


def tick_ru(now: float, cfg: dict, rt: Runtime, results: dict, host: str,
            tcp: dict | None = None, ping: dict | None = None) -> list[Alert]:
    """results — check-udp, tcp/ping — достижимость IP. Тревога, если жёсткий отказ
    UDP или адрес не доступен ни с одной ноды (см. ru_ip_blocked)."""
    alerts: list[Alert] = _ru_api_ok(now, cfg, rt)
    threshold = cfg.get("ru_threshold") or "most"
    udp_failed = ru_hard_fail(results, threshold) if results else False
    ip_failed = ru_ip_blocked(tcp, ping, threshold) if (tcp or ping) else False
    failed = udp_failed or ip_failed
    _store_results(rt.last_ru_results, results or {})
    if tcp is not None:
        _store_results(rt.last_tcp_results, tcp)
    if ping is not None:
        _store_results(rt.last_ping_results, ping)
    rt.last_ru_ts = now
    if failed:
        if rt.ru_fail_streak == 0:
            rt.ru_since = now
        rt.ru_fail_streak += 1
    elif (tcp or ping) and ru_ip_inconclusive(tcp, ping) and not udp_failed:
        # неполный замер: серию не рвём и не наращиваем
        return alerts
    else:
        if rt.ru_alarm:
            down = int(now - (rt.ru_since or now))
            alerts.append(Alert(
                key="ru", kind="recover",
                text=format_ru_recover(down, host, cfg),
                edit_message_id=rt.ru_msg_id,
                downtime_sec=down,
            ))
            rt.ru_alarm = False
            rt.ru_since = None
            rt.ru_cause = ""
        rt.ru_fail_streak = 0
        return alerts

    need = max(1, int(cfg.get("ru_consecutive") or 2))
    if rt.ru_fail_streak >= need and not rt.ru_alarm:
        rt.ru_alarm = True
        rt.ru_cause = "tcp" if ip_failed and not udp_failed else "udp"
        alerts.append(Alert(
            key="ru", kind="fail",
            text=(format_tcp_fail(tcp or {}, cfg, host, ping) if rt.ru_cause == "tcp"
                  else format_ru_fail(results, cfg, host)),
        ))
    return alerts


# --------------------------------------------------------------------------
# сохранение рантайма
# --------------------------------------------------------------------------

def run_ru_check(host: str, port: int, nodes: list[str],
                 http_get: Callable[[str], Any] | None = None,
                 sleeper: Callable[[float], None] | None = None,
                 deadline_s: int = 45,
                 now: Callable[[], float] | None = None,
                 kind: str = "udp") -> dict:
    """Запустить check-udp (или check-tcp) и дождаться ответов нод (или истечения срока)."""
    import time as _time
    sleeper = sleeper or _time.sleep
    now = now or _time.time
    target = host if kind == "ping" or not port else "%s:%d" % (host, port)
    started = start_check(kind, target, nodes, http_get)
    if not isinstance(started, dict):
        raise RuntimeError("check-%s: пустой ответ API" % kind)
    if started.get("error") and not started.get("request_id"):
        raise RuntimeError("check-%s: %s" % (kind, started.get("error")))
    rid = started.get("request_id")
    if not rid:
        raise RuntimeError("check-%s: нет request_id" % kind)
    deadline = now() + deadline_s
    last: dict = {}
    while now() < deadline:
        last = fetch_check_result(rid, http_get) or {}
        if last and all(v is not None for v in last.values()):
            return last
        sleeper(2)
    return last


def load_runtime(path: str) -> Runtime:
    try:
        with open(path, encoding="utf-8") as f:
            return Runtime.from_json(json.load(f))
    except (OSError, ValueError, TypeError):
        return Runtime()


def save_runtime(path: str, rt: Runtime) -> None:
    tmp = path + ".tmp"
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(rt.to_json(), f, ensure_ascii=False, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
