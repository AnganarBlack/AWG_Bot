# -*- coding: utf-8 -*-
"""Telegram-бот выдачи VPN-конфигов на сервере anganar.

Безопасный режим: бот меняет только пиров двух контейнеров Amnezia, каждая правка
идёт под блокировкой, с бэкапом и последующей сверкой. Любая удалённая операция
требует подтверждения кнопкой. Подробности — в CLAUDE.md проекта.
"""
from __future__ import annotations

import datetime
import fcntl
import html
import io
import json
import logging
import os
import re
import secrets
import threading
import time
import traceback

import telebot
from telebot import types

import awgctl
import amnezia_qr
import geoip
import monitor
from awgctl import TUNNELS, AwgError
import servers

BASE = awgctl.BASE
STATE_PATH = os.path.join(BASE, "state.json")
CONF_PATH = os.path.join(BASE, "bot.conf.json")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger("awgbot")


# --------------------------------------------------------------------------
# состояние
# --------------------------------------------------------------------------

def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return default


def save_state():
    tmp = STATE_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(STATE, f, ensure_ascii=False, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, STATE_PATH)


STATE = load_json(STATE_PATH, {"admins": [], "claim_code": "", "clients": {}})
if not STATE.get("claim_code"):
    STATE["claim_code"] = secrets.token_hex(4)
STATE.setdefault("owner", STATE["admins"][0] if STATE["admins"] else 0)
STATE.setdefault("admin_names", {})     # "uid" -> @username
STATE.setdefault("invites", {})         # код -> {"created": ts, "by": uid}
# ключ словаря clients — это и есть публичный ключ пира; в ранних записях его
# не дублировали внутрь, из-за чего выдача .vpn падала с KeyError: 'pub'
for _pub, _rec in STATE["clients"].items():
    _rec.setdefault("pub", _pub)
STATE["monitor"] = monitor.merge_config(STATE.get("monitor"))
MONITOR_STATE_PATH = os.path.join(BASE, "monitor_state.json")
BOT_CONF = load_json(CONF_PATH, {})
TOKEN = os.environ.get("AWGBOT_TOKEN") or BOT_CONF.get("token", "")
if not TOKEN:
    raise SystemExit("Токен не задан: положи его в %s или в AWGBOT_TOKEN" % CONF_PATH)

bot = telebot.TeleBot(TOKEN, parse_mode="HTML")

# что бот ждёт от пользователя текстом: uid -> {"what": ..., ...}
PENDING: dict[int, dict] = {}

INVITE_TTL = 24 * 3600          # код приглашения живёт сутки
WATCH_PERIOD = 600              # как часто сторож сверяет туннели
_INSTANCE_LOCK = None           # держим файл открытым, пока жив процесс


def is_admin(uid: int) -> bool:
    return uid in STATE["admins"]


def is_owner(uid: int) -> bool:
    """Владелец — тот, кто сделал /claim. Права у всех админов одинаковые,
    отличается он только правом приглашать и разжаловать."""
    return uid == STATE.get("owner") or (not STATE.get("owner") and is_admin(uid))


def remember_user(u) -> None:
    """Запомнить @имя админа, чтобы в списке доступа были не голые цифры."""
    if not is_admin(u.id):
        return
    label = ("@" + u.username) if u.username else (u.first_name or "")
    if label and STATE["admin_names"].get(str(u.id)) != label:
        STATE["admin_names"][str(u.id)] = label
        save_state()


def admin_label(uid: int) -> str:
    name = STATE["admin_names"].get(str(uid), "")
    tail = " · владелец" if uid == STATE.get("owner") else ""
    return ("%s (%s)%s" % (name, uid, tail)) if name else ("%s%s" % (uid, tail))


def notify_admins(text: str, except_uid: int | None = None) -> None:
    """Сказать остальным админам, что кто-то что-то поменял: админов несколько,
    и молчаливая правка чужого туннеля — худший из возможных сюрпризов."""
    for a in list(STATE["admins"]):
        if a == except_uid:
            continue
        try:
            bot.send_message(a, text)
        except Exception as e:
            log.warning("не доставлено админу %s: %s", a, e)


def esc(s) -> str:
    return html.escape(str(s), quote=False)


# --------------------------------------------------------------------------
# оформление
# --------------------------------------------------------------------------

def human_bytes(n: int) -> str:
    for unit in ("Б", "КБ", "МБ", "ГБ", "ТБ"):
        if n < 1024:
            return "%.0f %s" % (n, unit)
        n /= 1024.0
    return "%.1f ПБ" % n


def human_idle(idle) -> str:
    if idle is None:
        return "никогда"
    idle = int(idle)
    if idle < 90:
        return "только что"
    if idle < 3600:
        return "%d мин назад" % (idle // 60)
    if idle < 86400:
        return "%d ч назад" % (idle // 3600)
    return "%d дн назад" % (idle // 86400)


# «Сейчас в сети»: рукопожатие свежее этого порога. У живого туннеля оно
# пересогласовывается по таймерам самого WireGuard (rekey 120 с, reject
# 180 с), а keepalive = 25 не даёт клиенту замолчать, так что у реально
# подключённого рукопожатию почти всегда меньше трёх минут. Строгие 120 с
# (как в wg-easy) брать не стали: рестарт контейнера обнуляет рукопожатия
# в демоне, и на таком пороге все разом стали бы «офлайн». 10 минут — это
# запас на такой провал и на дрёму телефона, но всё ещё «подключён прямо
# сейчас», а не «заходил сегодня»: сутки показывали и тех, кто выходил на
# связь утром, — не то, что спрашивают у кнопки «Активные».
ONLINE_AFTER = 600


def dot(c: dict) -> str:
    """Зелёный — в сети прямо сейчас (порог `ONLINE_AFTER`), жёлтый — выходил на
    связь за последний месяц, серый — давно или никогда, пауза — отключён нами,
    песочные часы — срок кончается меньше чем через сутки.
    Зелёный означает ровно то же, что кнопка «Активные»: раньше он горел у всех,
    кто выходил на связь за сутки, и в списке почти не гас.
    Срок показываем значком только у тех, кому пора продлевать: в списке на кнопку
    отведено мало места, а «у кого горит» — единственное, что нужно видеть сразу."""
    if c.get("disabled"):
        return "⏸"
    exp = (STATE["clients"].get(c.get("pub", "")) or {}).get("expires")
    if exp and exp - time.time() < 86400:
        return "⏳"
    if c["idle"] is None:
        return "⚪"
    if c["idle"] < ONLINE_AFTER:
        return "🟢"
    if c["idle"] < 30 * 86400:
        return "🟡"
    return "⚪"


def list_title(mode: str) -> str:
    return "Сейчас в сети" if mode == "live" else "Все конфиги"


def main_menu(uid: int | None = None) -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup(row_width=1)
    kb.add(types.InlineKeyboardButton("➕ Создать конфиг", callback_data="new"))
    kb.add(types.InlineKeyboardButton("📋 Все конфиги", callback_data="cfg"))
    kb.add(types.InlineKeyboardButton("⚙️ Настройки", callback_data="set"))
    return kb


def home_button(kb: types.InlineKeyboardMarkup) -> types.InlineKeyboardMarkup:
    kb.add(types.InlineKeyboardButton("🏠 В меню", callback_data="home"))
    return kb


def back_home(kb: types.InlineKeyboardMarkup, back_cb: str, label: str = "◀ Назад") -> types.InlineKeyboardMarkup:
    """Одна строка: на уровень выше + в главное меню."""
    kb.row(types.InlineKeyboardButton(label, callback_data=back_cb),
           types.InlineKeyboardButton("🏠 В меню", callback_data="home"))
    return kb


def settings_back(kb: types.InlineKeyboardMarkup) -> types.InlineKeyboardMarkup:
    return back_home(kb, "set", "◀ Настройки")


def server_pick_back(tkey: str) -> tuple[str, str]:
    """Куда ведёт «назад» с экрана сервера: к выбору сервера, а если сервер один — в меню."""
    if len(TUNNELS) > 1:
        return "cfg", "◀ Серверы"
    return "home", "◀ Меню"


def server_back(kb: types.InlineKeyboardMarkup, tkey: str) -> types.InlineKeyboardMarkup:
    """Назад с экрана «внутри сервера» (список, чистка, целостность) — на экран сервера."""
    return back_home(kb, "cs:%s" % tkey, "◀ К серверу")


def server_name(t) -> str:
    return awgctl.server_label(t) or awgctl.tunnel_title(t)


def render_settings(chat_id, mid, uid: int):
    kb = types.InlineKeyboardMarkup(row_width=1)
    kb.add(types.InlineKeyboardButton("💾 Бэкапы", callback_data="backups"))
    if is_owner(uid):
        kb.add(types.InlineKeyboardButton("📡 Мониторинг", callback_data="mon"))
        kb.add(types.InlineKeyboardButton("🖥 Серверы", callback_data="srv"))
        kb.add(types.InlineKeyboardButton("👥 Доступ к боту", callback_data="access"))
    home_button(kb)
    safe_edit(chat_id, mid, "⚙️ <b>Настройки</b>", kb)


VPN_ONLY_KEYS = ("HeaderProtectionKey", "RandomTrailers")


def port_and_note(t) -> tuple[int, str]:
    """Порт и — только если есть настоящая особенность — пометка для экрана выбора сервера.
    HeaderProtectionKey/RandomTrailers в живом awg0.conf: приложение AmneziaWG такой схемы
    не понимает, подключаться надо через AmneziaVPN."""
    try:
        sc = awgctl.parse_conf(awgctl.read_file(t, t.conf))
        port = int(str(sc.params.get("ListenPort", "")).strip())
        if not 1 <= port <= 65535:
            raise ValueError
        note = "только AmneziaVPN" if any(k in sc.params for k in VPN_ONLY_KEYS) else ""
        return port, note
    except Exception:
        return t.port, ""


def render_cfg_pick(chat_id, mid):
    """«📋 Все конфиги»: выбор сервера. Сервер один — сразу его экран."""
    if len(TUNNELS) == 1:
        render_server_hub(chat_id, mid, next(iter(TUNNELS)))
        return
    kb = types.InlineKeyboardMarkup(row_width=1)
    dk = awgctl.default_key()
    for k, t in list(TUNNELS.items()):
        kb.add(types.InlineKeyboardButton(("⭐ " if k == dk else "") + server_name(t),
                                          callback_data="cs:%s" % k))
    home_button(kb)
    safe_edit(chat_id, mid, "📋 <b>Все конфиги</b>\n\nКакой сервер?", kb)


def render_server_hub(chat_id, mid, tkey: str):
    t = TUNNELS[tkey]
    kb = types.InlineKeyboardMarkup(row_width=1)
    kb.add(types.InlineKeyboardButton("📋 Все конфиги", callback_data="list:all:%s:0" % tkey))
    kb.add(types.InlineKeyboardButton("🟢 Активные", callback_data="list:live:%s:0" % tkey))
    kb.add(types.InlineKeyboardButton("🧹 Не подключались 2 недели", callback_data="stale:%s:0" % tkey))
    kb.add(types.InlineKeyboardButton("🩺 Проверка целостности", callback_data="health:%s" % tkey))
    back_home(kb, *server_pick_back(tkey))
    safe_edit(chat_id, mid, "📋 <b>%s</b>" % esc(server_name(t)), kb)


def show_menu(chat_id, message_id=None, text=None):
    if not text:
        servers, seen = [], set()
        for t in list(TUNNELS.values()):
            sk = (t.ssh, t.ssh_port)
            if sk in seen:
                continue
            seen.add(sk)
            label = awgctl.server_label(t)
            servers.append(("%s — " % esc(label) if label else "") +
                           "<code>%s</code>" % awgctl.host_of(t))
        text = (
            "🔐 <b>Конфиги VPN — серверы Anganar</b>\n" + "\n".join(servers) + "\n\n"
            "Бот правит только пиров туннелей Amnezia. Каждая правка — под бэкап "
            "и со сверкой; удаление только вручную и с подтверждением."
        )
    # бот приватный, чат всегда личный — chat_id совпадает с Telegram ID человека
    kb = main_menu(chat_id if isinstance(chat_id, int) else None)
    if message_id:
        try:
            bot.edit_message_text(text, chat_id, message_id, reply_markup=kb)
            return
        except Exception:
            pass
    bot.send_message(chat_id, text, reply_markup=kb)


# --------------------------------------------------------------------------
# вход
# --------------------------------------------------------------------------

@bot.message_handler(commands=["start", "menu", "help"])
def cmd_start(m):
    uid = m.from_user.id
    if not STATE["admins"]:
        bot.reply_to(
            m,
            "Бот ещё никому не принадлежит.\n"
            "Отправь <code>/claim КОД</code> — код лежит у того, кто ставил бота.",
        )
        return
    if not is_admin(uid):
        log.warning("отказ в доступе: uid=%s @%s", uid, m.from_user.username)
        bot.reply_to(m, "Этот бот приватный.\n\nЕсли тебе дали код приглашения — "
                        "пришли <code>/join КОД</code>.")
        return
    remember_user(m.from_user)
    show_menu(m.chat.id)


@bot.message_handler(commands=["claim"])
def cmd_claim(m):
    parts = m.text.split()
    if STATE["admins"]:
        bot.reply_to(m, "Владелец уже назначен.")
        return
    if len(parts) < 2 or parts[1].strip() != STATE["claim_code"]:
        bot.reply_to(m, "Код не подошёл.")
        return
    STATE["admins"].append(m.from_user.id)
    STATE["owner"] = m.from_user.id
    save_state()
    remember_user(m.from_user)
    awgctl.audit("CLAIM uid=%s @%s" % (m.from_user.id, m.from_user.username))
    bot.reply_to(m, "Готово, теперь бот твой.")
    show_menu(m.chat.id)


@bot.message_handler(commands=["whoami"])
def cmd_whoami(m):
    bot.reply_to(m, "Твой Telegram ID: <code>%s</code>" % m.from_user.id)


@bot.message_handler(commands=["join"])
def cmd_join(m):
    """Войти по одноразовому коду приглашения: /join a1b2c3d4"""
    parts = m.text.split()
    uid = m.from_user.id
    if is_admin(uid):
        bot.reply_to(m, "У тебя уже есть доступ.")
        show_menu(m.chat.id)
        return
    if not STATE["admins"]:
        bot.reply_to(m, "У бота ещё нет владельца. Нужен <code>/claim КОД</code>.")
        return
    code = parts[1].strip().lower() if len(parts) > 1 else ""
    inv = STATE["invites"].get(code)
    if not inv:
        log.warning("неверный код приглашения от uid=%s @%s", uid, m.from_user.username)
        bot.reply_to(m, "Код не подошёл.")
        return
    if time.time() - inv["created"] > INVITE_TTL:
        STATE["invites"].pop(code, None)
        save_state()
        bot.reply_to(m, "Код просрочен — попроси новый.")
        return
    STATE["invites"].pop(code, None)          # код одноразовый
    STATE["admins"].append(uid)
    save_state()
    remember_user(m.from_user)
    awgctl.audit("JOIN %s @%s by invite of %s" % (uid, m.from_user.username, inv["by"]))
    bot.reply_to(m, "Доступ выдан. Права такие же, как у владельца — "
                    "кроме приглашения новых людей.")
    show_menu(m.chat.id)
    notify_admins("👥 Новый администратор: %s" % esc(admin_label(uid)), except_uid=uid)


@bot.message_handler(commands=["grant"])
def cmd_grant(m):
    """Дать доступ по известному Telegram ID: /grant 123456789"""
    if not is_owner(m.from_user.id):
        return
    parts = m.text.split()
    if len(parts) < 2 or not parts[1].isdigit():
        bot.reply_to(m, "Формат: <code>/grant 123456789</code>\n"
                        "ID человек узнаёт командой <code>/whoami</code>.")
        return
    uid = int(parts[1])
    if uid not in STATE["admins"]:
        STATE["admins"].append(uid)
        save_state()
        awgctl.audit("GRANT %s by %s" % (uid, m.from_user.id))
        try:
            bot.send_message(uid, "Тебе выдали доступ к боту конфигов Anganar.",
                             reply_markup=main_menu(uid))
        except Exception:
            pass
    bot.reply_to(m, "Доступ выдан: <code>%s</code>" % uid)


# --------------------------------------------------------------------------
# список конфигов («опросник»)
# --------------------------------------------------------------------------

PAGE = 8


def render_list(chat_id, message_id, mode: str, tkey: str, page: int):
    t = TUNNELS[tkey]
    try:
        everyone = awgctl.list_clients(tkey)
    except AwgError as e:
        if not awgctl.is_remote(t):
            raise
        # второй сервер лежит — показываем это на месте списка, не ломая меню
        kb = types.InlineKeyboardMarkup(row_width=1)
        kb.add(types.InlineKeyboardButton("🔄 Повторить", callback_data="list:%s:%s:0" % (mode, tkey)))
        server_back(kb, tkey)
        safe_edit(chat_id, message_id,
                  "📋 <b>%s</b>\n\n❌ Сервер недоступен: %s\n\nКонфиги на других "
                  "серверах это не затрагивает." % (esc(awgctl.server_label(t) or tkey), esc(e)), kb)
        return
    if mode != "live":
        mode = "all"                 # прежние режимы «NewIP / не перешли» убраны
    if mode == "live":
        clients = [c for c in everyone
                   if c["idle"] is not None and c["idle"] < ONLINE_AFTER]
    else:
        clients = everyone
    total = len(clients)
    pages = max(1, (total + PAGE - 1) // PAGE)
    page = max(0, min(page, pages - 1))
    chunk = clients[page * PAGE:(page + 1) * PAGE]

    head = "📋 <b>%s</b>\n%s\n\n" % (list_title(mode), esc(server_name(t)))
    head += "Всего: <b>%d</b>%s\nПо алфавиту, безымянные — в конце.\n" % (
        total, "" if mode == "all" else " из %d" % len(everyone)
    )
    if mode == "live":
        head += "Связь была меньше %d минут назад.\n" % (ONLINE_AFTER // 60)
    if not chunk:
        head += "\nПусто."

    kb = types.InlineKeyboardMarkup(row_width=1)
    for c in chunk:
        # имя первым: список отсортирован по именам, глазами ищут тоже по ним
        kb.add(types.InlineKeyboardButton(
            "%s %s · %s" % (dot(c), c["name"][:28], c["ip"]),
            callback_data="peer:%s:%s" % (tkey, c["pub"][:16]),
        ))
    nav = []
    if page > 0:
        nav.append(types.InlineKeyboardButton("◀", callback_data="list:%s:%s:%d" % (mode, tkey, page - 1)))
    if pages > 1:
        nav.append(types.InlineKeyboardButton("%d/%d" % (page + 1, pages), callback_data="noop"))
    if page < pages - 1:
        nav.append(types.InlineKeyboardButton("▶", callback_data="list:%s:%s:%d" % (mode, tkey, page + 1)))
    if nav:
        kb.row(*nav)

    filters = [("all", "📋 Все"), ("live", "🟢 Активные")]
    kb.row(*[types.InlineKeyboardButton(label, callback_data="list:%s:%s:0" % (m, tkey))
             for m, label in filters if m != mode])
    server_back(kb, tkey)
    safe_edit(chat_id, message_id, head, kb)


def find_peer(tkey: str, short: str) -> dict | None:
    for c in awgctl.list_clients(tkey):
        if c["pub"].startswith(short):
            return c
    return None


def render_peer(chat_id, message_id, tkey: str, short: str):
    c = find_peer(tkey, short)
    if not c:
        safe_edit(chat_id, message_id, "Клиент не найден — возможно, уже удалён.",
                  home_button(types.InlineKeyboardMarkup()))
        return
    rec = STATE["clients"].get(c["pub"])
    t = TUNNELS[tkey]

    txt = (
        "%s <b>%s</b>\n\n"
        "Адрес: <code>%s</code>\n"
        "Туннель: %s\n"
        "Последний выход на связь: <b>%s</b>\n"
        "Трафик: ↓%s ↑%s\n"
    ) % (dot(c), esc(c["name"]), c["ip"], esc(awgctl.tunnel_title(t)),
         human_idle(c["idle"]), human_bytes(c["rx"]), human_bytes(c["tx"]))

    if rec:
        txt += "Создан ботом: %s\n" % time.strftime("%d.%m.%Y %H:%M", time.localtime(rec["created"]))
    else:
        txt += "\n⚠️ Создан <b>не ботом</b> — выдан кем-то раньше.\n"
    txt += expiry_line(rec)
    if c.get("disabled"):
        off_at = c.get("disabled_at")
        why = " по истечении срока" if c.get("disabled_reason") == "term" else ""
        txt += ("\n⏸ <b>Отключён%s</b>%s. Пира на сервере нет, VPN у человека не "
                "работает. Конфиг цел: включение вернёт тот же адрес и ключи. "
                "Если у человека конфиг от старого адреса сервера — после включения "
                "перешлите свежий.\n"
                % (" " + time.strftime("%d.%m.%Y", time.localtime(off_at)) if off_at else "", why))
    elif not c["in_runtime"]:
        txt += "\n⚠️ Есть в файле, но не поднят в памяти интерфейса.\n"
    if not c["in_table"]:
        txt += "\n⚠️ Нет в clientsTable — приложение AmneziaVPN может его стереть.\n"
    txt += "\n<code>%s</code>" % esc(c["pub"])

    kb = types.InlineKeyboardMarkup(row_width=3)
    if rec:
        kb.row(
            types.InlineKeyboardButton("📄 .conf", callback_data="give:conf:%s:%s" % (tkey, short)),
            types.InlineKeyboardButton("🔳 QR .conf", callback_data="give:qr:%s:%s" % (tkey, short)),
            types.InlineKeyboardButton("📝 .conf текстом",
                                       callback_data="give:ctext:%s:%s" % (tkey, short)),
        )
        kb.row(
            types.InlineKeyboardButton("📱 .vpn", callback_data="give:vpn:%s:%s" % (tkey, short)),
            types.InlineKeyboardButton("🔳 QR vpn://", callback_data="give:qrvpn:%s:%s" % (tkey, short)),
            types.InlineKeyboardButton("📝 vpn:// текстом",
                                       callback_data="give:vtext:%s:%s" % (tkey, short)),
        )
    if c.get("disabled"):
        kb.row(types.InlineKeyboardButton("▶️ Включить обратно",
                                          callback_data="on1:%s:%s" % (tkey, short)))
    else:
        kb.row(types.InlineKeyboardButton("⏸ Отключить",
                                          callback_data="off1:%s:%s" % (tkey, short)))
    row = [types.InlineKeyboardButton("✏️ Переименовать",
                                     callback_data="rename:%s:%s" % (tkey, short))]
    if rec and not c.get("disabled"):
        row.insert(0, types.InlineKeyboardButton("⏳ Срок",
                                                 callback_data="term:%s:%s" % (tkey, short)))
    row.append(types.InlineKeyboardButton("🗑 Удалить", callback_data="del1:%s:%s" % (tkey, short)))
    kb.row(*row)
    kb.add(types.InlineKeyboardButton("◀ К списку", callback_data="list:all:%s:0" % tkey))
    home_button(kb)
    safe_edit(chat_id, message_id, txt, kb)


def safe_edit(chat_id, message_id, text, kb):
    try:
        bot.edit_message_text(text, chat_id, message_id, reply_markup=kb)
    except Exception:
        bot.send_message(chat_id, text, reply_markup=kb)


# --------------------------------------------------------------------------
# чистка молчащих конфигов
# --------------------------------------------------------------------------

STALE_PAGE = 10
# uid -> {"tunnel": ..., "off": {pub, ...}} — живёт в памяти процесса до чистки
STALE: dict[int, dict] = {}


def stale_off(uid: int, tkey: str) -> set:
    """Снятые галочки. Хранится именно снятое, а не отмеченное: по умолчанию
    отмечены все, и кандидат, появившийся между обновлениями экрана, приходит
    отмеченным сам. Переключение туннеля начинает отбор заново — пачки разные."""
    st = STALE.get(uid)
    if not st or st["tunnel"] != tkey:
        st = STALE[uid] = {"tunnel": tkey, "off": set()}
    return st["off"]


def stale_toggle(uid: int, tkey: str, pub: str) -> None:
    off = stale_off(uid, tkey)
    if pub in off:
        off.discard(pub)
    else:
        off.add(pub)


def stale_pick(uid: int, tkey: str, cands: list[dict]) -> list[dict]:
    """Что реально уйдёт под нож при нажатии «Удалить отмеченные»."""
    off = stale_off(uid, tkey)
    return [c for c in cands if c["pub"] not in off]


def stale_note(c: dict, rec: dict | None) -> str:
    """Почему конфиг попал в кандидаты и откуда он взялся.

    «Никогда» само по себе ничего не говорит: так выглядит и брошенный год назад
    конфиг, и выданный час назад. Дату создания знаем только по своим записям —
    её и показываем, чтобы свежий конфиг было видно до нажатия кнопки.
    """
    what = ("на связь <b>не выходил ни разу</b>" if c["idle"] is None
            else "последний раз на связи %s" % human_idle(c["idle"]))
    if rec:
        return "%s, создан ботом %s" % (what, human_idle(time.time() - rec["created"]))
    return "%s, создан <b>не ботом</b>" % what


def name_lines(clients: list[dict], limit: int = 30) -> str:
    out = ["• %s · <code>%s</code>" % (esc(c["name"]), c["ip"]) for c in clients[:limit]]
    if len(clients) > limit:
        out.append("…и ещё %d" % (len(clients) - limit))
    return "\n".join(out) or "— пусто"


def stale_candidates(tkey: str) -> list[dict]:
    """Кандидаты на чистку, кроме недавно выданных.

    Конфиг, который выдали вчера и которым ещё не воспользовались, формально
    подходит под «ни разу не выходил на связь», но предлагать его к удалению
    рано — даём ему те же две недели, что и остальным.
    """
    fresh = time.time() - awgctl.STALE_AFTER
    cands = awgctl.stale_clients(awgctl.list_clients(tkey))
    return [c for c in cands
            if (STATE["clients"].get(c["pub"], {}).get("created") or 0) <= fresh]


def other_tunnels(tkey: str) -> list[str]:
    """Остальные туннели — на них ставятся кнопки «показать». Раньше кнопка была
    одна и переключала жёстко awg1↔awg2; с появлением третьего туннеля до него
    было просто не добраться ни из списка конфигов, ни с экрана чистки."""
    return [k for k in list(TUNNELS) if k != tkey]


def render_stale(chat_id, mid, uid: int, tkey: str, page: int, cands=None):
    # список кандидатов стоит трёх обращений в контейнер, поэтому если вызывающий
    # его уже собрал (галочка, «снять все») — переиспользуем, а не читаем заново
    cands = stale_candidates(tkey) if cands is None else cands
    off = stale_off(uid, tkey)
    off &= {c["pub"] for c in cands}          # ключи исчезнувших кандидатов не копим
    t = TUNNELS[tkey]
    kb = types.InlineKeyboardMarkup(row_width=1)

    if not cands:
        server_back(kb, tkey)
        safe_edit(chat_id, mid,
                  "🧹 <b>Не подключались 2 недели</b>\n%s\n\nТаких конфигов нет: все "
                  "выходили на связь за последние 14 дней." % esc(awgctl.tunnel_title(t)), kb)
        return

    pages = max(1, (len(cands) + STALE_PAGE - 1) // STALE_PAGE)
    page = max(0, min(page, pages - 1))
    chunk = cands[page * STALE_PAGE:(page + 1) * STALE_PAGE]
    chosen = stale_pick(uid, tkey, cands)

    txt = ("🧹 <b>Не подключались 2 недели</b>\n%s\n\n"
           "Кандидатов: <b>%d</b>, отмечено <b>%d</b>. Тык по строке снимает и "
           "возвращает галочку.\n\n"
           "⚠️ Сюда попадают и конфиги, которые <b>не выходили на связь ни разу</b> — "
           "в том числе созданные только что, до которых человек ещё не добрался. "
           "Снимай с таких галочку.\n"
           "Удаление необратимо: у конфигов «создан не ботом» приватный ключ есть "
           "только у их владельца, заново такой же не собрать.\n\n"
           % (esc(awgctl.tunnel_title(t)), len(cands), len(chosen)))
    for c in chunk:
        txt += "%s <b>%s</b> · <code>%s</code>\n     %s\n" % (
            "☐" if c["pub"] in off else "☑", esc(c["name"]), c["ip"],
            stale_note(c, STATE["clients"].get(c["pub"])))

    for c in chunk:
        kb.add(types.InlineKeyboardButton(
            "%s %s · %s" % ("☐" if c["pub"] in off else "☑", c["name"][:24], c["ip"]),
            callback_data="stx:%s:%s:%d" % (tkey, c["pub"][:16], page)))
    nav = []
    if page > 0:
        nav.append(types.InlineKeyboardButton("◀", callback_data="stale:%s:%d" % (tkey, page - 1)))
    if pages > 1:
        nav.append(types.InlineKeyboardButton("%d/%d" % (page + 1, pages), callback_data="noop"))
    if page < pages - 1:
        nav.append(types.InlineKeyboardButton("▶", callback_data="stale:%s:%d" % (tkey, page + 1)))
    if nav:
        kb.row(*nav)
    # 1 — отметить все, 0 — снять все; кнопка предлагает то, чего сейчас нет
    kb.add(types.InlineKeyboardButton(
        "☑ Отметить все" if off else "☐ Снять все",
        callback_data="stall:%s:%d:%d" % (tkey, 1 if off else 0, page)))
    if chosen:
        kb.add(types.InlineKeyboardButton("🗑 Удалить отмеченные (%d)" % len(chosen),
                                          callback_data="stdel:%s" % tkey))
    server_back(kb, tkey)
    safe_edit(chat_id, mid, txt, kb)


# --------------------------------------------------------------------------
# выдача файлов
# --------------------------------------------------------------------------

def safe_filename(name: str) -> str:
    keep = [ch if (ch.isalnum() or ch in "-_") else "-" for ch in name]
    out = "".join(keep).strip("-") or "client"
    return out[:40]


FORMATS = {
    # что шлём по выбору «для какого приложения»
    "vpn": ("vpn", "qrvpn"),
    "wg": ("conf", "qr"),
    "both": ("conf", "vpn", "qr", "qrvpn"),
}

# всё, что бот умеет прислать по одной кнопке: файлы, картинки и текст в чат
KINDS = ("conf", "vpn", "qr", "qrvpn", "ctext", "vtext")

TG_LIMIT = 4096                 # предел Telegram на текст одного сообщения


def client_conf(tkey: str, rec: dict) -> str:
    t = TUNNELS[tkey]
    return awgctl.build_conf(t, rec["priv"], rec["ip"], rec["server_pub"], rec["psk"])


def client_link(tkey: str, rec: dict) -> str:
    t = TUNNELS[tkey]
    return awgctl.build_vpn_link(
        t, rec["priv"], rec.get("pub") or "", rec["ip"], rec["server_pub"], rec["psk"],
        description=t.vpn_desc or ("Anganar %s" % ("NL" if t.obfuscated else "WG")),
    )


def send_text_or_file(chat_id, intro: str, payload: str, wrap: str,
                      fname: str, note: str) -> None:
    """Прислать текстом, пока помещается в сообщение, иначе файлом с пояснением.

    Пояснение и сам текст уходят **двумя** сообщениями. Одним было неудобно на
    телефоне: «копировать» на сообщении утаскивает и пояснение вместе с ссылкой,
    а руками выделять тысячу символов на экране — то ещё удовольствие. Отдельным
    сообщением копируется ровно то, что нужно.

    Предел в 4096 символов достижим по-настоящему: ссылка `vpn://` несёт внутри
    себя весь клиентский конфиг вместе с параметрами обфускации. Telegram лишнее
    просто отрежет, и человек получит ссылку, которая молча не импортируется, —
    поэтому при переполнении уходит файл.
    """
    body = "<%s>%s</%s>" % (wrap, esc(payload), wrap)
    if len(body) > TG_LIMIT:
        f = io.BytesIO(payload.encode("utf-8"))
        f.name = fname
        bot.send_document(chat_id, f, caption=note, parse_mode="HTML")
        return
    bot.send_message(chat_id, intro)
    bot.send_message(chat_id, body)


def send_qr(chat_id, payload: str, fname: str, caption: str) -> None:
    """QR картинкой в чат. Коррекция ошибок — минимальная: ссылка `vpn://` длиннее
    конфига, и на уровне L код выходит версии 26 вместо 30, то есть заметно реже
    и устойчивее к пережатию, которое Telegram делает с фотографиями."""
    try:
        import qrcode
        qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_L, box_size=8)
        qr.add_data(payload)
        qr.make(fit=True)
        buf = io.BytesIO()
        qr.make_image().save(buf, format="PNG")
        buf.seek(0)
        buf.name = "%s.png" % fname
        bot.send_photo(chat_id, buf, caption=caption, parse_mode="HTML")
    except Exception as e:
        log.warning("QR не собрался: %s", e)


def send_vpn_qr(chat_id, vpn_link: str, fname: str, caption: str) -> None:
    """Серия QR в формате AmneziaVPN: анимированный GIF (~1 кадр/с).

    Один плотный QR со всей ссылкой vpn:// приложение тоже иногда читает, но
    официальный экспорт режет сжатый конфиг на чанки с magic 1984 — сканер
    в AmneziaVPN собирает их, пока крутится анимация. Если GIF не собрался,
    остаётся старый одиночный QR как запасной путь.
    """
    try:
        gif = amnezia_qr.build_gif(vpn_link)
        n = amnezia_qr._chunk_count(len(amnezia_qr.vpn_payload_bytes(vpn_link)))
        buf = io.BytesIO(gif)
        buf.name = "%s.gif" % fname
        extra = "" if n == 1 else (
            "\nКадров: <b>%d</b>, по секунде. Держи камеру, пока приложение "
            "не напишет, что собрало все части." % n)
        try:
            bot.send_animation(chat_id, buf, caption=caption + extra, parse_mode="HTML")
        except Exception:
            buf.seek(0)
            bot.send_document(chat_id, buf, caption=caption + extra, parse_mode="HTML")
    except Exception as e:
        log.warning("анимированный QR vpn:// не собрался: %s", e)
        send_qr(chat_id, vpn_link, fname, caption)


def send_configs(chat_id, tkey: str, rec: dict, kinds=("conf", "vpn", "qr")):
    t = TUNNELS[tkey]
    fname = safe_filename(rec["name"])
    tag = str(awgctl.listen_port(t))

    if "conf" in kinds:
        f = io.BytesIO(client_conf(tkey, rec).encode("utf-8"))
        f.name = "%s-%s.conf" % (fname, tag)
        bot.send_document(
            chat_id, f,
            caption="📄 <b>Для приложения AmneziaWG</b> (и любого WireGuard-клиента).\n"
                    "Открыть файл → импорт туннеля.",
            parse_mode="HTML",
        )

    if "vpn" in kinds:
        f = io.BytesIO(client_link(tkey, rec).encode("utf-8"))
        f.name = "%s-%s.vpn" % (fname, tag)
        bot.send_document(
            chat_id, f,
            caption="📱 <b>Для приложения AmneziaVPN</b>.\n"
                    "В приложении: «+» → «У меня есть данные для подключения» → выбрать файл.",
            parse_mode="HTML",
        )

    if "qr" in kinds:
        send_qr(chat_id, client_conf(tkey, rec), fname,
                "🔳 QR того же <b>.conf</b> — сканировать в AmneziaWG.")

    if "qrvpn" in kinds:
        send_vpn_qr(chat_id, client_link(tkey, rec), "%s-vpn" % fname,
                    "🔳 Анимированный QR ссылки <b>vpn://</b> — сканировать в AmneziaVPN: "
                    "«+» → «Ввести ключ вручную» → значок QR. Открой картинку на весь экран.")

    # текстом — когда файл девать некуда: чужой телефон, рабочий компьютер,
    # пересылка в другой мессенджер. Блок <pre>/<code> в Telegram копируется целиком
    if "ctext" in kinds:
        text = client_conf(tkey, rec)
        send_text_or_file(
            chat_id,
            "📝 <b>Конфиг текстом</b> — «%s», <code>%s</code>\n"
            "Следующим сообщением идёт только сам конфиг: тык по блоку копирует "
            "его целиком, ничего лишнего не прицепится. В AmneziaWG или "
            "WireGuard: новый туннель → создать из текста → вставить."
            % (esc(rec["name"]), rec["ip"]),
            text, "pre", "%s-%s.conf" % (fname, tag),
            "📄 Конфиг длиннее одного сообщения Telegram — держи файлом.")

    if "vtext" in kinds:
        link = client_link(tkey, rec)
        send_text_or_file(
            chat_id,
            "📝 <b>Ссылка для AmneziaVPN</b> — «%s», <code>%s</code>\n"
            "Следующим сообщением идёт только ссылка: тык по ней копирует её "
            "целиком, ничего лишнего не прицепится. В приложении: «+» → «У меня "
            "есть данные для подключения» → вставить ссылку."
            % (esc(rec["name"]), rec["ip"]),
            link, "code", "%s-%s.vpn" % (fname, tag),
            "📱 Ссылка не влезла в сообщение Telegram (предел %d символов) — держи "
            "файлом. В приложении AmneziaVPN: «+» → «У меня есть данные для "
            "подключения» → выбрать файл." % TG_LIMIT)


# --------------------------------------------------------------------------
# сроки действия конфигов
# --------------------------------------------------------------------------

PERIODS = [(0, "♾ Без ограничения"), (7, "7 дней"), (30, "30 дней"), (90, "90 дней")]


def closed_tunnel_note(tkey: str) -> str:
    """Сообщение на случай, когда жмут кнопку создания на закрытом туннеле —
    например, из старого сообщения, которое висит в чате со вчера."""
    return ("🚫 <b>%s</b> закрыт для новых конфигов.\n\nВыданные раньше продолжают "
            "работать, их видно в списке, им можно менять срок, отключать и "
            "удалять. Новых людей заводи на действующем туннеле."
            % esc(awgctl.tunnel_title(TUNNELS[tkey])))


def period_keyboard(prefix: str, first: tuple[int, str] | None = None) -> types.InlineKeyboardMarkup:
    """Кнопки выбора срока. `prefix` — начало callback_data, к нему дописывается
    число дней или `other`. `first` — что поставить первой кнопкой: при продлении
    это прежний срок, чтобы «ещё столько же» делалось одним тыком."""
    kb = types.InlineKeyboardMarkup(row_width=2)
    shown = list(PERIODS)
    if first and first[0] not in [d for d, _ in shown]:
        shown.insert(0, first)
    elif first:
        shown.remove(next(x for x in shown if x[0] == first[0]))
        shown.insert(0, first)
    kb.add(*[types.InlineKeyboardButton(label, callback_data="%s:%d" % (prefix, days))
             for days, label in shown])
    kb.add(types.InlineKeyboardButton("✏️ Другое число дней", callback_data="%s:other" % prefix))
    kb.add(types.InlineKeyboardButton("↩️ Отмена", callback_data="home"))
    return kb


def expiry_line(rec: dict | None) -> str:
    """Строка про срок для карточки клиента."""
    if not rec:
        return ""
    exp = rec.get("expires")
    if not exp:
        return "Срок: <b>без ограничения</b>\n"
    return "Срок: <b>%s</b>\n" % esc(awgctl.human_expiry(exp))


def set_term(pub: str, days: int) -> dict:
    """Проставить срок записи клиента. Возвращает саму запись."""
    rec = STATE["clients"][pub]
    rec["days"] = int(days)
    rec["expires"] = awgctl.expires_at(time.time(), int(days))
    rec.pop("warned", None)          # новый срок — новое предупреждение
    save_state()
    return rec


def format_keyboard(tkey: str) -> types.InlineKeyboardMarkup:
    t = TUNNELS[tkey]
    kb = types.InlineKeyboardMarkup(row_width=1)
    kb.add(types.InlineKeyboardButton(
        "📱 Приложение AmneziaVPN — файл .vpn" + ("" if t.obfuscated else " ⚠️"),
        callback_data="mkgo:%s:vpn" % tkey))
    kb.add(types.InlineKeyboardButton(
        "📄 AmneziaWG / WireGuard — .conf и QR", callback_data="mkgo:%s:wg" % tkey))
    kb.add(types.InlineKeyboardButton("📦 Прислать оба формата",
                                      callback_data="mkgo:%s:both" % tkey))
    kb.add(types.InlineKeyboardButton("↩️ Отмена", callback_data="home"))
    return kb


def ask_format(chat_id, tkey: str, draft: dict) -> None:
    t = TUNNELS[tkey]
    hint = (
        "• <b>AmneziaVPN</b> — приложение с логотипом Amnezia, куда конфиг "
        "импортируют одним файлом <code>.vpn</code>.\n"
        "• <b>AmneziaWG / WireGuard</b> — клиент, который принимает обычный "
        "<code>.conf</code> или QR-код.\n"
    )
    if not t.obfuscated:
        hint += ("\n⚠️ На этом туннеле формат <code>.vpn</code> ещё не проверен живым "
                 "импортом — надёжный путь тут <code>.conf</code>.\n")
    days = draft.get("days", 0)
    term = "без ограничения" if not days else "%d дн (до %s)" % (
        days, datetime.datetime.fromtimestamp(
            awgctl.expires_at(time.time(), days) - 1, awgctl.MSK).strftime("%d.%m.%Y"))
    bot.send_message(
        chat_id,
        "Проверь перед созданием:\n\n"
        "Имя: <b>%s</b>\nТуннель: %s\nАдрес: <code>%s</code>\nСрок: <b>%s</b>\n\n"
        "<b>Для какого приложения конфиг?</b>\n%s\n"
        "Существующие конфиги не затрагиваются: новый пир добавляется на живую, "
        "без перезапуска туннеля." % (esc(draft["name"]), esc(awgctl.tunnel_title(t)), draft["ip"],
                                      esc(term), hint),
        reply_markup=format_keyboard(tkey),
    )


def apply_term(chat_id, mid, tkey: str, short: str, days: int, uid: int) -> None:
    """Поставить конфигу новый срок и показать карточку в новом виде."""
    pc = find_peer(tkey, short)
    rec = STATE["clients"].get(pc["pub"]) if pc else None
    if not rec:
        bot.send_message(chat_id, "❌ Конфиг не найден или создан не ботом.")
        return
    set_term(rec["pub"], days)
    word = "без ограничения" if not days else awgctl.human_expiry(rec["expires"])
    awgctl.audit("TERM %s %s %s дн" % (tkey, rec["ip"], days))
    if mid:
        render_peer(chat_id, mid, tkey, short)
    else:
        bot.send_message(chat_id, "⏳ Срок для «%s»: <b>%s</b>" % (esc(rec["name"]), esc(word)))
    notify_admins("⏳ %s изменил срок конфига «%s» (<code>%s</code>): %s"
                  % (esc(admin_label(uid)), esc(rec["name"]), rec["ip"], esc(word)),
                  except_uid=uid)


def enable_with_term(chat_id, mid, tkey: str, short: str, days: int, uid: int) -> None:
    """Вернуть отключённый конфиг на туннель и сразу задать ему новый срок.
    Без нового срока сторож отключил бы его обратно на первом же круге."""
    pc = find_peer(tkey, short)
    if not pc:
        bot.send_message(chat_id, "❌ Конфиг не найден.")
        return
    res = awgctl.enable_client(tkey, pc["pub"])
    if pc["pub"] in STATE["clients"]:
        set_term(pc["pub"], days)
    word = "без ограничения" if not days else awgctl.human_expiry(
        STATE["clients"].get(pc["pub"], {}).get("expires"))
    if mid:
        render_peer(chat_id, mid, tkey, short)
    else:
        bot.send_message(chat_id, "▶️ «%s» включён, срок: <b>%s</b>"
                         % (esc(res["name"] or pc["name"]), esc(word)))
    notify_admins("▶️ %s включил обратно конфиг «%s» (<code>%s</code>, %s), срок: %s"
                  % (esc(admin_label(uid)), esc(res["name"] or pc["name"]), res["ip"],
                     esc(awgctl.tunnel_title(TUNNELS[tkey])), esc(word)), except_uid=uid)


def give_keyboard(tkey: str, short: str, fmt: str) -> types.InlineKeyboardMarkup:
    """Кнопки выдачи под сообщением «✅ Создан …».

    Раньше файлы просто прилетали один раз, а кнопки «что прислать» были только
    в карточке клиента — до неё надо идти через список. Жать эти можно любые и
    сколько угодно раз: «пришли ещё раз, я потерял» звучит в том же диалоге.

    Набор зависит от формата. QR есть у обоих: и у `.conf`, и у ссылки `vpn://`.
    Раньше у `.vpn` его не было — считалось, что AmneziaVPN коды не сканирует, а
    ссылка в код не влезает. Ни то, ни другое давно не так: сканер в приложении
    есть, а ссылка (1229–1344 символа) укладывается в QR версии 25–26 и читается
    даже после того, как Telegram пережмёт картинку.
    """
    def b(text, kind):
        return types.InlineKeyboardButton(
            text, callback_data="give:%s:%s:%s" % (kind, tkey, short))

    kb = types.InlineKeyboardMarkup(row_width=3)
    if fmt == "vpn":
        kb.row(b("📄 Файл", "vpn"), b("🔳 QR", "qrvpn"), b("📝 Текстом в чат", "vtext"))
    elif fmt == "wg":
        kb.row(b("📄 Файл", "conf"), b("🔳 QR", "qr"), b("📝 Текстом в чат", "ctext"))
    else:
        kb.row(b("📄 Файл .conf", "conf"), b("🔳 QR .conf", "qr"), b("📝 .conf текстом", "ctext"))
        kb.row(b("📱 Файл .vpn", "vpn"), b("🔳 QR vpn://", "qrvpn"), b("📝 vpn:// текстом", "vtext"))
    return home_button(kb)


# --------------------------------------------------------------------------
# колбэки
# --------------------------------------------------------------------------

@bot.callback_query_handler(func=lambda c: True)
def on_callback(c):
    if not is_admin(c.from_user.id):
        bot.answer_callback_query(c.id, "Бот приватный.")
        return
    chat_id, mid = c.message.chat.id, c.message.message_id
    data = c.data
    try:
        route(c, chat_id, mid, data)
    except KeyError as e:
        missing = e.args[0] if e.args else None
        if isinstance(missing, str) and missing in data.split(":") and missing not in TUNNELS:
            # кнопка из старого сообщения: сервер уже убран из бота
            bot.answer_callback_query(c.id, "Этот сервер уже убран из бота")
            show_menu(chat_id, mid)
            return
        log.error("callback %s: %s", data, traceback.format_exc())
        bot.answer_callback_query(c.id, "Сбой")
        bot.send_message(chat_id, "❌ Внутренний сбой: <code>%s</code>" % esc(e))
    except AwgError as e:
        bot.answer_callback_query(c.id, "Ошибка")
        bot.send_message(chat_id, "❌ <b>Не выполнено.</b>\n%s\n\nНичего не изменено." % esc(e))
    except Exception as e:
        log.error("callback %s: %s", data, traceback.format_exc())
        bot.answer_callback_query(c.id, "Сбой")
        bot.send_message(chat_id, "❌ Внутренний сбой: <code>%s</code>" % esc(e))


def route(c, chat_id, mid, data):
    parts = data.split(":")
    head = parts[0]

    if head == "noop":
        bot.answer_callback_query(c.id)

    elif head == "home":
        bot.answer_callback_query(c.id)
        show_menu(chat_id, mid)

    elif head == "list":
        bot.answer_callback_query(c.id)
        render_list(chat_id, mid, parts[1], parts[2], int(parts[3]))

    elif head == "peer":
        bot.answer_callback_query(c.id)
        render_peer(chat_id, mid, parts[1], parts[2])

    # ---------------- создание ----------------
    elif head == "new":
        bot.answer_callback_query(c.id)
        open_tunnels = {k: t for k, t in list(TUNNELS.items()) if t.accepts_new}
        if not open_tunnels:
            safe_edit(chat_id, mid,
                      "➕ <b>Новый конфиг</b>\n\nСоздавать не на чем: все туннели "
                      "закрыты для новых выдач.",
                      home_button(types.InlineKeyboardMarkup()))
            return
        kb = types.InlineKeyboardMarkup(row_width=1)
        dk = awgctl.default_key()
        multi = len(TUNNELS) > 1
        open_tunnels = dict(sorted(open_tunnels.items(), key=lambda kv: 0 if kv[0] == dk else 1))
        for k, t in open_tunnels.items():
            name = awgctl.server_label(t)
            if awgctl.server_unavailable(t):
                label = "%s · недоступен" % (name or t.port)
            else:
                port, note = port_and_note(t)
                label = " · ".join(x for x in (name, str(port), note) if x)
            if k == dk and multi:
                label = "⭐ " + label
            kb.add(types.InlineKeyboardButton(label, callback_data="new_t:%s" % k))
        home_button(kb)
        safe_edit(chat_id, mid, "➕ <b>Новый конфиг</b>", kb)

    elif head == "cfg":
        bot.answer_callback_query(c.id)
        render_cfg_pick(chat_id, mid)

    elif head == "cs":
        bot.answer_callback_query(c.id)
        render_server_hub(chat_id, mid, parts[1])

    elif head == "set":
        bot.answer_callback_query(c.id)
        render_settings(chat_id, mid, c.from_user.id)

    elif head == "new_t":
        bot.answer_callback_query(c.id)
        if not TUNNELS[parts[1]].accepts_new:
            safe_edit(chat_id, mid, closed_tunnel_note(parts[1]),
                      home_button(types.InlineKeyboardMarkup()))
            return
        PENDING[c.from_user.id] = {"what": "name", "tunnel": parts[1]}
        safe_edit(chat_id, mid,
                  "Пришли <b>имя</b> для конфига — по нему его будет видно в списке.\n"
                  "Например: <code>Ната телефон</code>\n\n"
                  "Отменить — /menu",
                  types.InlineKeyboardMarkup())

    elif head == "mkgo":
        draft = DRAFTS.pop(c.from_user.id, None)
        fmt = parts[2] if len(parts) > 2 else "both"
        if not draft or draft["tunnel"] != parts[1] or fmt not in FORMATS:
            bot.answer_callback_query(c.id, "Заготовка потерялась")
            safe_edit(chat_id, mid,
                      "Заготовка потерялась (бот перезапускался). Начни создание заново.",
                      home_button(types.InlineKeyboardMarkup()))
            return
        tkey, name = draft["tunnel"], draft["name"]
        if not TUNNELS[tkey].accepts_new:
            bot.answer_callback_query(c.id, "Туннель закрыт для новых")
            safe_edit(chat_id, mid, closed_tunnel_note(tkey),
                      home_button(types.InlineKeyboardMarkup()))
            return
        bot.answer_callback_query(c.id, "Создаю…")
        safe_edit(chat_id, mid, "⏳ Создаю конфиг «%s»…" % esc(name),
                  types.InlineKeyboardMarkup())
        rec = awgctl.add_client(tkey, name)
        STATE["clients"][rec["pub"]] = {
            "name": name, "ip": rec["ip"], "tunnel": tkey, "pub": rec["pub"],
            "priv": rec["priv"], "psk": rec["psk"], "server_pub": rec["server_pub"],
            "created": rec["created"], "by": c.from_user.id,
            "days": int(draft.get("days", 0)),
            "expires": awgctl.expires_at(rec["created"], int(draft.get("days", 0))),
        }
        save_state()
        t = TUNNELS[tkey]
        safe_edit(chat_id, mid,
                  "✅ <b>Создан «%s»</b>\nАдрес <code>%s</code>, %s\n\n"
                  "Файлы — следующими сообщениями. Кнопки ниже присылают то же самое "
                  "ещё раз: файлом, QR-кодом или текстом прямо в чат. Нажимать можно "
                  "любые и сколько угодно раз.\n\n"
                  "Старые конфиги не тронуты — проверено сверкой файла, памяти "
                  "интерфейса и clientsTable." % (esc(name), rec["ip"], esc(awgctl.tunnel_title(t))),
                  give_keyboard(tkey, rec["pub"][:16], fmt))
        send_configs(chat_id, tkey, STATE["clients"][rec["pub"]], kinds=FORMATS[fmt])
        notify_admins("➕ %s создал конфиг «%s» (<code>%s</code>, %s)"
                      % (esc(admin_label(c.from_user.id)), esc(name), rec["ip"], esc(awgctl.tunnel_title(t))),
                      except_uid=c.from_user.id)

    # ---------------- выдача ----------------
    elif head == "give":
        kind, tkey, short = parts[1], parts[2], parts[3]
        if kind not in KINDS:
            bot.answer_callback_query(c.id)
            return
        pc = find_peer(tkey, short)
        rec = STATE["clients"].get(pc["pub"]) if pc else None
        if not rec:
            bot.answer_callback_query(c.id, "Ключа нет — конфиг не восстановить")
            return
        bot.answer_callback_query(c.id, "Отправляю")
        send_configs(chat_id, tkey, rec, kinds=(kind,))

    # ---------------- переименование ----------------
    elif head == "rename":
        bot.answer_callback_query(c.id)
        pc = find_peer(parts[1], parts[2])
        if not pc:
            return
        PENDING[c.from_user.id] = {"what": "rename", "tunnel": parts[1], "pub": pc["pub"]}
        bot.send_message(chat_id, "Пришли новое имя для «%s». Отменить — /menu" % esc(pc["name"]))

    # ---------------- сроки ----------------
    elif head == "newper":
        bot.answer_callback_query(c.id)
        tkey, val = parts[1], parts[2]
        draft = DRAFTS.get(c.from_user.id)
        if not draft or draft["tunnel"] != tkey:
            safe_edit(chat_id, mid, "Заготовка потерялась — начни заново: /menu",
                      home_button(types.InlineKeyboardMarkup()))
            return
        if val == "other":
            PENDING[c.from_user.id] = {"what": "days", "target": "new", "tunnel": tkey}
            safe_edit(chat_id, mid, "Пришли число дней. <b>0</b> — без ограничения.",
                      types.InlineKeyboardMarkup())
            return
        draft["days"] = int(val)
        safe_edit(chat_id, mid, "Срок принят.", types.InlineKeyboardMarkup())
        ask_format(chat_id, tkey, draft)

    elif head == "term":
        bot.answer_callback_query(c.id)
        tkey, short = parts[1], parts[2]
        pc = find_peer(tkey, short)
        rec = STATE["clients"].get(pc["pub"]) if pc else None
        if not rec:
            bot.answer_callback_query(c.id, "Конфиг создан не ботом — срок ставить некуда")
            return
        prev = int(rec.get("days") or 0)
        first = (prev, "↻ Ещё %d дн" % prev) if prev else None
        safe_edit(chat_id, mid,
                  "⏳ <b>Срок для «%s»</b>\nСейчас: %s\n\nНовый срок считается от "
                  "сегодняшнего дня." % (esc(rec["name"]), esc(awgctl.human_expiry(rec.get("expires")))),
                  period_keyboard("termset:%s:%s" % (tkey, short), first))

    elif head == "termset":
        bot.answer_callback_query(c.id)
        tkey, short, val = parts[1], parts[2], parts[3]
        if val == "other":
            PENDING[c.from_user.id] = {"what": "days", "target": "term",
                                       "tunnel": tkey, "short": short}
            safe_edit(chat_id, mid, "Пришли число дней. <b>0</b> — без ограничения.",
                      types.InlineKeyboardMarkup())
            return
        apply_term(chat_id, mid, tkey, short, int(val), c.from_user.id)

    elif head == "onterm":
        bot.answer_callback_query(c.id)
        tkey, short, val = parts[1], parts[2], parts[3]
        if val == "other":
            PENDING[c.from_user.id] = {"what": "days", "target": "enable",
                                       "tunnel": tkey, "short": short}
            safe_edit(chat_id, mid, "Пришли число дней. <b>0</b> — без ограничения.",
                      types.InlineKeyboardMarkup())
            return
        enable_with_term(chat_id, mid, tkey, short, int(val), c.from_user.id)

    # ---------------- отключение и возврат ----------------
    elif head in ("off1", "on1"):
        bot.answer_callback_query(c.id)
        tkey, short = parts[1], parts[2]
        pc = find_peer(tkey, short)
        if not pc:
            return
        if head == "off1":
            res = awgctl.disable_client(tkey, pc["pub"], pc["name"], reason="manual")
            # карточка перерисуется уже в новом состоянии — с обратной кнопкой
            render_peer(chat_id, mid, tkey, short)
            notify_admins("⏸ %s отключил конфиг «%s» (<code>%s</code>, %s)"
                          % (esc(admin_label(c.from_user.id)),
                             esc(res["name"] or pc["name"]), res["ip"],
                             esc(awgctl.tunnel_title(TUNNELS[tkey]))), except_uid=c.from_user.id)
            return
        # включение спрашивает срок: у отключённого по сроку дата в прошлом, и без
        # нового срока сторож погасил бы его снова на ближайшем круге
        rec = STATE["clients"].get(pc["pub"], {})
        prev = int(rec.get("days") or 0)
        first = (prev, "↻ Ещё %d дн" % prev) if prev else None
        safe_edit(chat_id, mid,
                  "▶️ <b>Включаем «%s»</b>\n\nНа какой срок? Отсчёт пойдёт от "
                  "сегодняшнего дня." % esc(pc["name"]),
                  period_keyboard("onterm:%s:%s" % (tkey, short), first))

    # ---------------- удаление ----------------
    elif head == "del1":
        bot.answer_callback_query(c.id)
        tkey, short = parts[1], parts[2]
        pc = find_peer(tkey, short)
        if not pc:
            return
        mine = pc["pub"] in STATE["clients"]
        txt = ("🗑 <b>Удалить конфиг?</b>\n\n"
               "«%s», адрес <code>%s</code>\n%s\n"
               "Последний выход на связь: <b>%s</b>\n\n") % (
            esc(pc["name"]), pc["ip"], esc(awgctl.tunnel_title(TUNNELS[tkey])), human_idle(pc["idle"]))
        if not mine:
            txt += ("⚠️ <b>Этот конфиг создан не ботом.</b> Он выдан кому-то раньше, "
                    "и человек, скорее всего, им пользуется. После удаления его "
                    "VPN перестанет работать, а вернуть конфиг будет нечем — "
                    "приватный ключ есть только у него.\n\n")
        if pc["idle"] is not None and pc["idle"] < 86400:
            txt += "⚠️ Конфиг <b>активен</b>: связь была %s.\n\n" % human_idle(pc["idle"])
        txt += "Отменять после удаления будет нечего — подтверди осознанно."
        kb = types.InlineKeyboardMarkup(row_width=1)
        kb.add(types.InlineKeyboardButton(
            "⚠️ Да, удалить «%s»" % pc["name"][:20],
            callback_data="del2:%s:%s" % (tkey, short)))
        kb.add(types.InlineKeyboardButton("↩️ Отмена", callback_data="peer:%s:%s" % (tkey, short)))
        safe_edit(chat_id, mid, txt, kb)

    elif head == "del2":
        tkey, short = parts[1], parts[2]
        pc = find_peer(tkey, short)
        if not pc:
            bot.answer_callback_query(c.id, "Уже удалён")
            return
        bot.answer_callback_query(c.id, "Удаляю…")
        safe_edit(chat_id, mid, "⏳ Удаляю «%s»…" % esc(pc["name"]), types.InlineKeyboardMarkup())
        res = awgctl.delete_client(tkey, pc["pub"])
        STATE["clients"].pop(pc["pub"], None)
        save_state()
        safe_edit(chat_id, mid,
                  "✅ <b>Удалён «%s»</b> (<code>%s</code>).\n\n"
                  "Остальные пиры на месте — сверено по файлу, памяти интерфейса и "
                  "clientsTable. Снимок до удаления: <code>%s</code>"
                  % (esc(pc["name"]), pc["ip"], esc(os.path.basename(res["backup"]))),
                  home_button(types.InlineKeyboardMarkup()))
        notify_admins("🗑 %s удалил конфиг «%s» (<code>%s</code>, %s)"
                      % (esc(admin_label(c.from_user.id)), esc(pc["name"]), pc["ip"],
                         esc(awgctl.tunnel_title(TUNNELS[tkey]))),
                      except_uid=c.from_user.id)

    # ---------------- чистка молчащих ----------------
    elif head == "stale":
        bot.answer_callback_query(c.id)
        render_stale(chat_id, mid, c.from_user.id, parts[1], int(parts[2]))

    elif head == "stx":
        tkey, short, page = parts[1], parts[2], int(parts[3])
        cands = stale_candidates(tkey)
        pc = next((x for x in cands if x["pub"].startswith(short)), None)
        if not pc:
            bot.answer_callback_query(c.id, "Конфига уже нет в списке")
            render_stale(chat_id, mid, c.from_user.id, tkey, page, cands)
            return
        stale_toggle(c.from_user.id, tkey, pc["pub"])
        bot.answer_callback_query(
            c.id, "%s %s" % ("снято" if pc["pub"] in stale_off(c.from_user.id, tkey)
                             else "отмечено", pc["name"][:20]))
        render_stale(chat_id, mid, c.from_user.id, tkey, page, cands)

    elif head == "stall":
        tkey, on, page = parts[1], parts[2] == "1", int(parts[3])
        cands = stale_candidates(tkey)
        off = stale_off(c.from_user.id, tkey)
        off.clear()
        if not on:
            off.update(x["pub"] for x in cands)
        bot.answer_callback_query(c.id, "Отмечены все" if on else "Галочки сняты")
        render_stale(chat_id, mid, c.from_user.id, tkey, page, cands)

    elif head == "stdel":
        bot.answer_callback_query(c.id)
        tkey = parts[1]
        chosen = stale_pick(c.from_user.id, tkey, stale_candidates(tkey))
        if not chosen:
            render_stale(chat_id, mid, c.from_user.id, tkey, 0)
            return
        foreign = [x for x in chosen if x["pub"] not in STATE["clients"]]
        never = [x for x in chosen if x["idle"] is None]
        txt = ("🗑 <b>Удалить отмеченные конфиги?</b>\n%s\n\n"
               "Под удаление отмечено: <b>%d</b>\n\n%s\n\n"
               % (esc(awgctl.tunnel_title(TUNNELS[tkey])), len(chosen), name_lines(chosen)))
        if foreign:
            txt += ("⚠️ Из них <b>%d созданы не ботом</b> — выданы кому-то раньше. "
                    "Приватного ключа от них нет ни у кого, кроме владельцев "
                    "устройств: вернуть такой конфиг будет нечем.\n\n" % len(foreign))
        if never:
            txt += ("⚠️ <b>%d ни разу не выходили на связь.</b> Если какой-то из них "
                    "выдан на днях и человек просто не успел подключиться — вернись "
                    "и сними галочку.\n\n" % len(never))
        txt += ("Удаляю по одному, со сверкой после каждого; снимок обоих туннелей "
                "делается один на всю пачку. При первой же ошибке чистка "
                "останавливается, остальные не трогаются.")
        kb = types.InlineKeyboardMarkup(row_width=1)
        kb.add(types.InlineKeyboardButton("⚠️ Да, удалить (%d)" % len(chosen),
                                          callback_data="stgo:%s" % tkey))
        kb.add(types.InlineKeyboardButton("↩️ Отмена", callback_data="stale:%s:0" % tkey))
        safe_edit(chat_id, mid, txt, kb)

    elif head == "stgo":
        tkey = parts[1]
        uid = c.from_user.id
        chosen = stale_pick(uid, tkey, stale_candidates(tkey))
        if not chosen:
            bot.answer_callback_query(c.id, "Уже нечего удалять")
            render_stale(chat_id, mid, uid, tkey, 0)
            return
        by_pub = {x["pub"]: x for x in chosen}
        bot.answer_callback_query(c.id, "Чищу…")
        safe_edit(chat_id, mid, "⏳ Удаляю отмеченные конфиги (%d)…" % len(chosen),
                  types.InlineKeyboardMarkup())
        res = awgctl.delete_many(tkey, [x["pub"] for x in chosen])
        for pub in res["deleted"]:
            STATE["clients"].pop(pub, None)
        save_state()
        STALE.pop(uid, None)
        # отчёт собирается уже после удаления — падать тут нельзя ни при какой
        # рассинхронизации, иначе человек увидит «внутренний сбой» вместо итога
        gone = [by_pub.get(p, {"name": p[:16], "ip": "?"}) for p in res["deleted"]]
        t = TUNNELS[tkey]
        txt = ("%s <b>Удалено %d из %d</b>\n%s\n\n%s\n\n"
               % ("✅" if not res["error"] else "⚠️", len(res["deleted"]),
                  res["total"], esc(awgctl.tunnel_title(t)), name_lines(gone)))
        if res["error"]:
            txt += ("<b>Чистка остановлена</b> на «%s»:\n%s\n\nОстальные отмеченные "
                    "не тронуты — повтори чистку, когда разберёшься с причиной.\n\n"
                    % (esc(by_pub.get(res["failed"], {}).get("name", res["failed"][:16])),
                       esc(res["error"])))
        txt += ("Чужие пиры на месте — сверка после каждого удаления. Снимок до "
                "чистки: <code>%s</code>" % esc(os.path.basename(res["backup"])))
        kb = types.InlineKeyboardMarkup(row_width=1)
        kb.add(types.InlineKeyboardButton("🧹 К списку молчащих", callback_data="stale:%s:0" % tkey))
        home_button(kb)
        safe_edit(chat_id, mid, txt, kb)
        notify_admins("🧹 %s почистил молчащие конфиги на %s: удалено %d из %d\n%s"
                      % (esc(admin_label(uid)), esc(awgctl.tunnel_title(t)), len(res["deleted"]),
                         res["total"], name_lines(gone)),
                      except_uid=uid)

    # ---------------- мониторинг (только владелец) ----------------
    elif head == "mon":
        if not is_owner(c.from_user.id):
            bot.answer_callback_query(c.id, "Только владелец бота")
            return
        route_monitor(c, chat_id, mid, parts)

    # ---------------- серверы (только владелец) ----------------
    elif head in ("srv", "srv_add", "srv_rm", "srv_rm1", "srv_rm2", "srv_rm3", "srv_rm4",
                  "srv_upd", "srv_cancel", "srv_geoname", "srv_flag", "srv_inst"):
        if not is_owner(c.from_user.id):
            bot.answer_callback_query(c.id, "Только владелец бота")
            return
        route_servers(c, chat_id, mid, head, parts)

    # ---------------- целостность ----------------
    elif head == "health":
        # старая кнопка без сервера (из прежнего главного меню) — просто в меню
        tkey = parts[1] if len(parts) > 1 else ""
        if tkey not in TUNNELS:
            bot.answer_callback_query(c.id)
            show_menu(chat_id, mid)
            return
        bot.answer_callback_query(c.id, "Проверяю…")
        t = TUNNELS[tkey]
        lines = ["🩺 <b>Проверка целостности</b>\n"]
        try:
            r = awgctl.integrity(tkey)
        except AwgError as e:
            lines.append("<b>%s</b>" % esc(server_name(t)))
            lines.append("❌ %s\n" % esc(e))
        else:
            lines.append("<b>%s</b>" % esc(r["title"]))
            lines.append("файл %d · в памяти %d · в clientsTable %d" %
                         (r["file"], r["runtime"], r["table"]))
            if r["ok"]:
                lines.append("✅ сходится\n")
            else:
                if r["file_not_runtime"]:
                    lines.append("⚠️ в файле, но не подняты: %d" % len(r["file_not_runtime"]))
                if r["runtime_not_file"]:
                    lines.append("⚠️ подняты, но нет в файле (пропадут при рестарте): %d"
                                 % len(r["runtime_not_file"]))
                if r["file_not_table"]:
                    lines.append("⚠️ нет в clientsTable (приложение AmneziaVPN может стереть): %d"
                                 % len(r["file_not_table"]))
                lines.append("")
            if t.accepts_new:
                try:
                    lines.append("Свободный адрес для следующего конфига: <code>%s</code>"
                                 % awgctl.next_free_ip(tkey))
                except AwgError:
                    pass
        safe_edit(chat_id, mid, "\n".join(lines), server_back(types.InlineKeyboardMarkup(), tkey))

    elif head == "backups":
        bot.answer_callback_query(c.id)
        items = awgctl.list_backups()[:15]
        txt = ("💾 <b>Бэкапы</b>\n\nСнимок конфигов и clientsTable обоих контейнеров "
               "делается автоматически перед каждой правкой.\nЛежат в "
               "<code>/services/awgbot/data/backups/</code>\n\n")
        txt += "\n".join("• <code>%s</code>" % esc(i) for i in items) or "Пока пусто."
        kb = types.InlineKeyboardMarkup()
        kb.add(types.InlineKeyboardButton("📸 Снять сейчас", callback_data="backup_now"))
        settings_back(kb)
        safe_edit(chat_id, mid, txt, kb)

    elif head == "backup_now":
        bot.answer_callback_query(c.id, "Снимаю…")
        p = awgctl.make_backup("manual")
        bot.send_message(chat_id, "✅ Снимок сделан: <code>%s</code>" % esc(os.path.basename(p)))

    # ---------------- доступ к боту ----------------
    elif head in ("access", "invite", "revoke1", "revoke2"):
        if not is_owner(c.from_user.id):
            bot.answer_callback_query(c.id, "Только владелец бота")
            return
        route_access(c, chat_id, mid, head, parts)

    else:
        # кнопка из очень старого меню, которой больше нет, — просто главное меню
        bot.answer_callback_query(c.id)
        show_menu(chat_id, mid)


def render_access(chat_id, mid, note: str = ""):
    live = [(code, inv) for code, inv in STATE["invites"].items()
            if time.time() - inv["created"] <= INVITE_TTL]
    txt = ("👥 <b>Доступ к боту</b>\n\n"
           "У всех, кто здесь есть, права одинаковые: создание, выдача, "
           "переименование и удаление конфигов. Только владелец может приглашать "
           "и убирать людей.\n\n<b>Сейчас с доступом:</b>\n")
    txt += "\n".join("• %s" % esc(admin_label(a)) for a in STATE["admins"])
    if live:
        txt += "\n\n<b>Коды приглашения (не использованы):</b>\n"
        txt += "\n".join("• <code>%s</code> — ещё %d ч"
                         % (esc(code), max(0, int((INVITE_TTL - (time.time() - inv["created"])) // 3600)))
                         for code, inv in live)
    if note:
        txt += "\n\n" + note
    kb = types.InlineKeyboardMarkup(row_width=1)
    kb.add(types.InlineKeyboardButton("➕ Пригласить человека", callback_data="invite"))
    for a in STATE["admins"]:
        if a == STATE.get("owner"):
            continue
        kb.add(types.InlineKeyboardButton("➖ Убрать %s" % admin_label(a)[:28],
                                          callback_data="revoke1:%s" % a))
    settings_back(kb)
    safe_edit(chat_id, mid, txt, kb)


def route_access(c, chat_id, mid, head, parts):
    if head == "access":
        bot.answer_callback_query(c.id)
        render_access(chat_id, mid)

    elif head == "invite":
        code = secrets.token_hex(4)
        STATE["invites"][code] = {"created": time.time(), "by": c.from_user.id}
        save_state()
        awgctl.audit("INVITE %s by %s" % (code, c.from_user.id))
        bot.answer_callback_query(c.id, "Код готов")
        bot.send_message(
            chat_id,
            "Перешли человеку это сообщение:\n\n"
            "<code>/join %s</code>\n\n"
            "Он должен открыть @%s и отправить эту строку. Код одноразовый и "
            "действует сутки. Права у него будут такие же, как у тебя, кроме "
            "приглашения новых." % (code, bot.get_me().username),
        )
        render_access(chat_id, mid)

    elif head == "revoke1":
        uid = int(parts[1])
        bot.answer_callback_query(c.id)
        kb = types.InlineKeyboardMarkup(row_width=1)
        kb.add(types.InlineKeyboardButton("⚠️ Да, убрать", callback_data="revoke2:%s" % uid))
        kb.add(types.InlineKeyboardButton("↩️ Отмена", callback_data="access"))
        safe_edit(chat_id, mid,
                  "Убрать доступ у %s?\n\nОн перестанет видеть меню бота. Уже выданные "
                  "им конфиги продолжат работать — их надо удалять отдельно."
                  % esc(admin_label(uid)), kb)

    elif head == "revoke2":
        uid = int(parts[1])
        if uid == STATE.get("owner"):
            bot.answer_callback_query(c.id, "Владельца снять нельзя")
            return
        if uid in STATE["admins"]:
            STATE["admins"].remove(uid)
            save_state()
            awgctl.audit("REVOKE %s by %s" % (uid, c.from_user.id))
        bot.answer_callback_query(c.id, "Убран")
        render_access(chat_id, mid, note="✅ Доступ снят у <code>%s</code>." % uid)


# заготовки создания: uid -> {"tunnel", "name", "ip"}; живут до подтверждения кнопкой
DRAFTS: dict[int, dict] = {}


# --------------------------------------------------------------------------
# серверы: список, добавление, удаление (только владелец)
# --------------------------------------------------------------------------

SRV_DIALOG_TTL = 600            # диалог добавления живёт 10 минут
SRV_BUSY: set = set()           # серверы, с которыми сейчас что-то делается (двойной клик)


def _default_note(k: str) -> str:
    t = TUNNELS.get(k)
    if not t or len(TUNNELS) < 1:
        return ""
    return "\n⭐ Сервер по умолчанию теперь: %s.\n" % esc(awgctl.server_label(t) or k)


def _no_remove_note(k: str) -> str:
    return ("Это последний сервер — убрать его нельзя: боту должно быть чем управлять."
            if k in TUNNELS and servers.is_last(k) else "Такого сервера нет.")


def render_servers(chat_id, mid, note: str = "") -> None:
    lines = ["🖥 <b>Серверы</b>\n"]
    dk = awgctl.default_key()
    for k, t in list(TUNNELS.items()):
        label = esc(awgctl.server_label(t) or k)
        kind = "по SSH" if awgctl.is_remote(t) else "здесь работает бот, локально"
        down = awgctl.server_unavailable(t) if awgctl.is_remote(t) else ""
        lines.append("%s<b>%s</b> — <code>%s</code>, порт %d, %s%s" % (
            "⭐ " if k == dk and len(TUNNELS) > 1 else "• ",
            label, awgctl.host_of(t), t.port, kind, " · ❌ недоступен" if down else ""))
    if len(TUNNELS) > 1:
        lines.append("\n⭐ — сервер по умолчанию: на нём создаются новые конфиги. Если его убрать, "
                     "по умолчанию станет следующий в списке.")
    lines.append("\nНовый сервер добавляется по паролю root один раз: бот ставит туда "
                 "свою обёртку и ключ и дальше ходит только по ключу. Нужен "
                 "AmneziaWG-контейнер <code>amnezia-awg2</code>; если его на сервере нет, бот "
                 "предложит поставить AmneziaWG сам. Страну и флаг бот подскажет по IP.")
    if note:
        lines.append("\n" + note)
    kb = types.InlineKeyboardMarkup(row_width=2)
    btns = [types.InlineKeyboardButton("➕ Добавить сервер", callback_data="srv_add")]
    if len(TUNNELS) > 1:
        btns.append(types.InlineKeyboardButton("➖ Удалить сервер", callback_data="srv_rm"))
    kb.row(*btns)
    settings_back(kb)
    safe_edit(chat_id, mid, "\n".join(lines), kb)


def _srv_prompt(chat_id, mid, text: str, rows=None) -> None:
    """Шаг диалога «➕ Добавить сервер» — правкой того же сообщения. rows — ряды
    кнопок-подсказок над «✖️ Отмена»; ввод текстом работает как раньше."""
    kb = types.InlineKeyboardMarkup()
    for row in rows or []:
        kb.row(*row)
    kb.add(types.InlineKeyboardButton("✖️ Отмена", callback_data="srv_cancel"))
    safe_edit(chat_id, mid, text + "\n\nОтменить — /cancel", kb)


def _srv_steps(p: dict) -> int:
    return 3 if p.get("local") else 4


def _ask_name(chat_id, mid, p: dict) -> None:
    geo = p.get("geo")
    rows = []
    hint = ""
    if geo:
        hint = "📍 По IP это <b>%s %s</b>.\n\n" % (geo["flag"], esc(geo["country"]))
        rows.append([types.InlineKeyboardButton("📍 %s" % geo["country"], callback_data="srv_geoname")])
    _srv_prompt(chat_id, mid, "➕ <b>Новый сервер</b> <code>%s</code> · шаг 2 из %d\n\n"
                "%s%sКак его называть в боте? Например <code>Амстердам</code>%s."
                % (p["host"], _srv_steps(p),
                   "Это сам сервер бота: SSH и пароль не нужны, возьму контейнер "
                   "по docker.\n\n" if p.get("local") else "", hint,
                   " — или кнопка ниже" if geo else ""), rows)


def _ask_flag(chat_id, mid, p: dict, manual: bool = False) -> None:
    geo = p.get("geo")
    rows = []
    if geo and not manual:
        rows.append([types.InlineKeyboardButton("%s %s (по IP)" % (geo["flag"], geo["country"]),
                                                callback_data="srv_flag:geo")])
    if not manual:
        rows.append([types.InlineKeyboardButton("✏️ Другой флаг", callback_data="srv_flag:other"),
                     types.InlineKeyboardButton("Без флага", callback_data="srv_flag:none")])
    else:
        rows.append([types.InlineKeyboardButton("Без флага", callback_data="srv_flag:none")])
    if manual:
        text = ("➕ <b>%s</b> · шаг 3 из %d\n\nПришли <b>флаг</b> эмодзи сообщением, например 🇩🇪, "
                "или «-», если без флага." % (esc(p["name"]), _srv_steps(p)))
    else:
        text = ("➕ <b>%s</b> · шаг 3 из %d\n\n%sВыбери <b>флаг</b> кнопкой или пришли эмодзи, "
                "например 🇳🇱, или «-», если без флага." % (
                    esc(p["name"]), _srv_steps(p),
                    ("📍 По IP сервер в стране <b>%s %s</b>.\n" % (geo["flag"], esc(geo["country"])))
                    if geo else ""))
    _srv_prompt(chat_id, mid, text, rows)


def _flag_chosen(uid, chat_id, mid, p: dict, flag: str) -> None:
    """Флаг выбран (кнопкой или текстом): локальный сервер — сразу добавить,
    удалённый — спросить пароль."""
    if p.get("local"):
        add_local_server(uid, chat_id, mid, p["name"], flag)
        return
    p.update(what="srv_pass", flag=flag)
    PENDING[uid] = p
    _srv_prompt(chat_id, mid, "➕ <b>%s %s</b> · шаг 4 из 4\n\nПришли <b>пароль</b> "
                "пользователя сервера (обычно root).\n\n🔒 Сообщение с паролем я сразу "
                "удалю. Пароль нужен один раз — поставить ключ бота; он не сохраняется "
                "ни в файлах, ни в журнале." % (esc(p["flag"]), esc(p["name"])))


_INSTALL_LOCK = threading.Lock()   # двойное нажатие «Установить» не запускает две установки
SRV_INSTALL_TTL = 300           # сколько пароль ждёт «✅ Установить» в памяти


def _forget_install(uid: int, tok: str | None = None) -> dict | None:
    """Снять ожидание установки и стереть пароль из памяти. tok — только своё."""
    p = PENDING.get(uid)
    if not p or p.get("what") != "srv_install" or (tok is not None and p.get("tok") != tok):
        return None
    PENDING.pop(uid, None)
    return p


def _install_expired(uid: int, tok: str, chat_id, mid) -> None:
    p = _forget_install(uid, tok)
    if p is not None:
        p.pop("password", None)
        render_servers(chat_id, mid, note="⌛ Подтверждение установки истекло — пароль забыт. "
                                          "Начни добавление заново.")


def ask_install(uid, chat_id, mid, e, target: str, name: str, flag: str, password: str, arch) -> None:
    """На сервере нет AmneziaWG: спросить, ставить ли. Пароль живёт только в
    PENDING (память процесса) до SRV_INSTALL_TTL, «Отмена», ошибки или конца."""
    tok = secrets.token_hex(4)
    PENDING[uid] = {"what": "srv_install", "mid": mid, "at": time.time(), "tok": tok,
                    "target": target, "name": name, "flag": flag, "fp": e.fingerprint,
                    "arch_key": (arch[1]["key"] if arch else None), "password": password,
                    "missing": list(e.missing)}
    tm = threading.Timer(SRV_INSTALL_TTL, _install_expired, args=(uid, tok, chat_id, mid))
    tm.daemon = True
    tm.start()
    kb = types.InlineKeyboardMarkup(row_width=1)
    kb.add(types.InlineKeyboardButton("✅ Установить AmneziaWG 2.0", callback_data="srv_inst:%s" % tok))
    kb.add(types.InlineKeyboardButton("❌ Отмена", callback_data="srv_cancel"))
    if servers.CONTAINER in e.missing:
        head = ("На сервере <code>%s</code> не найден контейнер <code>%s</code>. "
                "Установить AmneziaWG 2.0 автоматически?" % (esc(e.host), servers.CONTAINER))
    else:
        head = ("На сервере <code>%s</code> нет %s — нужно боту. Поставить?"
                % (esc(e.host), esc(", ".join(e.missing))))
    extra = [x for x in e.missing if x != servers.CONTAINER]
    safe_edit(chat_id, mid,
              "⚙️ <b>%s %s</b>\n\n%s\n\n"
              "Что сделаю: %sсоберу контейнер <code>%s</code> из официального Dockerfile "
              "AmneziaVPN, сгенерирую свежие ключи и параметры маскировки, открою случайный "
              "UDP-порт 30000–55000, затем поставлю обёртку и ключ бота. Займёт 2–5 минут.\n\n"
              "🔒 Пароль держу только в памяти, не дольше %d минут; «Отмена» — забываю сразу."
              % (esc(flag), esc(name), head,
                 ("поставлю %s, " % esc(", ".join(extra))) if extra else "",
                 servers.CONTAINER, SRV_INSTALL_TTL // 60), kb)


def rollback_note(e) -> str:
    """Приписка к ошибке добавления сервера — только если бот успел что-то
    поменять на сервере. Состояние отката add_server кладёт в e.rollback."""
    rb = getattr(e, "rollback", None)
    if rb == "done":
        return "\n\nВсё, что успел поставить на сервер, откатил."
    if rb == "partial":
        return ("\n\nОткатить удалось не всё: часть изменений на сервере могла остаться. "
                "Проверь сервер перед повторной попыткой.")
    if rb == "failed":
        return ("\n\nОткатить изменения на сервере не удалось. "
                "Проверь сервер перед повторной попыткой.")
    return ""


def run_add_server(uid, chat_id, mid, target: str, password: str, name: str, flag: str,
                   upd: bool = False, arch_key: str | None = None, install: bool = False,
                   expect_fp: str = "") -> None:
    """Подключить сервер с прогрессом в том же сообщении. NeedInstall → вопрос
    об установке. Ошибка — сообщение с «🔁 Заново» (на сервере всё откачено)."""
    arch = None if upd else servers.find_archive(servers.parse_target(target)[1])
    title = "Ставлю AmneziaWG на" if install else "Добавляю сервер"

    def progress(msg):
        safe_edit(chat_id, mid, "⏳ <b>%s %s</b>\n\n%s" % (title, esc(name), esc(msg)),
                  types.InlineKeyboardMarkup())
    try:
        try:
            res = servers.add_server(target, password, name, flag, progress=progress,
                                     key=(arch[1]["key"] if arch else arch_key), update=upd,
                                     install=install, expect_fp=expect_fp)
        except servers.NeedInstall as e:
            if install:
                raise AwgError(str(e))
            ask_install(uid, chat_id, mid, e, target, name, flag, password, arch)
            return
        finally:
            password = None
    except AwgError as e:
        kb = types.InlineKeyboardMarkup(row_width=2)
        kb.row(types.InlineKeyboardButton("🔁 Заново", callback_data="srv_add"),
               types.InlineKeyboardButton("🖥 Серверы", callback_data="srv"))
        safe_edit(chat_id, mid, "❌ <b>Сервер не добавлен</b>\n%s%s" % (e, rollback_note(e)), kb)
        return
    if upd:
        render_servers(chat_id, mid, note="✅ Обёртка на сервере %s обновлена. Теперь «➖ Удалить сервер» → "
                       "сервер → «🧨 Удалить вместе с Amnezia»." % esc(awgctl.server_label(res["tunnel"])))
        return
    restored = servers.restore_state(STATE, *arch) if arch else 0
    if restored:
        save_state()
    t = res["tunnel"]
    inst = res.get("installed") or {}
    inst_note = ""
    if inst.get("created"):
        inst_note = "\n🆕 AmneziaWG установлен ботом (контейнер %s, UDP-порт %d)." % (
            servers.CONTAINER, inst.get("port") or res["port"])
    elif inst:
        inst_note = "\n🆕 Доставил: %s." % ", ".join(
            x for x, k in (("docker", "docker_installed"), ("python3", "python_installed")) if inst.get(k))
    render_servers(chat_id, mid, note=(
        "✅ <b>Сервер %s добавлен</b>\nКлюч сервера (закреплён): <code>%s %s</code>\n"
        "AmneziaWG: порт %d, пиров %d. Ключ бота: %s.%s%s\n\nСоздавать конфиги на нём — «➕ Создать конфиг»." % (
            esc(awgctl.server_label(t)), esc(res["key_type"]), esc(res["fingerprint"]),
            res["port"], res["peers"], "дописан" if res["key_added"] else "уже был",
            ("\nВернул записи бота о %d конф." % restored) if restored else "", inst_note)))
    notify_admins("➕ Добавлен сервер %s" % esc(awgctl.server_label(t)), except_uid=uid)



def route_servers(c, chat_id, mid, head, parts) -> None:
    uid = c.from_user.id
    bot.answer_callback_query(c.id)
    if head == "srv":
        render_servers(chat_id, mid)
    elif head == "srv_cancel":
        p = PENDING.pop(uid, None)
        if p:
            p.pop("password", None)
        render_servers(chat_id, mid, note="Добавление отменено.")
    elif head in ("srv_geoname", "srv_flag"):
        p = PENDING.get(uid)
        want = "srv_name" if head == "srv_geoname" else "srv_flag"
        if not p or p.get("what") != want or time.time() - p.get("at", 0) > SRV_DIALOG_TTL:
            PENDING.pop(uid, None)
            render_servers(chat_id, mid, note="⌛ Диалог добавления устарел — начни заново.")
            return
        if head == "srv_geoname":
            p.update(what="srv_flag", name=(p.get("geo") or {}).get("country", "")[:32] or p["host"])
            _ask_flag(chat_id, mid, p)
            return
        choice = parts[1] if len(parts) > 1 else ""
        if choice == "other":
            _ask_flag(chat_id, mid, p, manual=True)
        elif choice == "geo" and p.get("geo"):
            PENDING.pop(uid, None)
            _flag_chosen(uid, chat_id, mid, p, p["geo"]["flag"])
        elif choice == "none":
            PENDING.pop(uid, None)
            _flag_chosen(uid, chat_id, mid, p, "")
    elif head == "srv_inst":
        tok = parts[1] if len(parts) > 1 else ""
        # забрать подтверждение атомарно: повторное нажатие уже ничего не найдёт
        with _INSTALL_LOCK:
            p = _forget_install(uid, tok)
        if p is None:
            render_servers(chat_id, mid, note="⌛ Подтверждение устарело — начни добавление заново.")
            return
        password = None
        try:
            # пароль забираем до того, как стираем его из записи
            password = p.pop("password", None)
            if time.time() - p.get("at", 0) > SRV_INSTALL_TTL:
                render_servers(chat_id, mid, note="⌛ Подтверждение установки истекло — пароль забыт.")
                return
            if not password:
                render_servers(chat_id, mid, note="⌛ Пароль уже забыт — начни добавление заново.")
                return
            run_add_server(uid, chat_id, mid, p["target"], password, p["name"], p["flag"],
                           arch_key=p.get("arch_key"), install=True, expect_fp=p.get("fp", ""))
        finally:
            password = None
            p.clear()
    elif head == "srv_add":
        old = PENDING.pop(uid, None)
        if old:
            old.pop("password", None)
        PENDING[uid] = {"what": "srv_host", "mid": mid, "at": time.time()}
        _srv_prompt(chat_id, mid,
                    "➕ <b>Новый сервер</b> · шаг 1 из 4\n\nПришли <b>IP-адрес</b> сервера.\n"
                    "Например <code>203.0.113.7</code>; другой порт SSH — "
                    "<code>203.0.113.7:2222</code>; не root — <code>admin@203.0.113.7</code>.")
    elif head == "srv_rm":
        if len(TUNNELS) <= 1:
            render_servers(chat_id, mid, note="Это последний сервер — убрать его нельзя.")
            return
        kb = types.InlineKeyboardMarkup(row_width=1)
        for k, t in list(TUNNELS.items()):
            kb.add(types.InlineKeyboardButton("➖ %s" % (awgctl.server_label(t) or k),
                                              callback_data="srv_rm1:%s" % k))
        kb.add(types.InlineKeyboardButton("↩️ Назад", callback_data="srv"))
        safe_edit(chat_id, mid, "➖ <b>Какой сервер убрать из бота?</b>\n\n"
                  "Последний оставшийся сервер убрать нельзя.", kb)
    elif head == "srv_rm1":
        k = parts[1] if len(parts) > 1 else ""
        t = TUNNELS.get(k)
        if not t or servers.is_last(k):
            render_servers(chat_id, mid, note=_no_remove_note(k))
            return
        local = not awgctl.is_remote(t)
        n = sum(1 for r in STATE["clients"].values() if r.get("tunnel") == k)
        label = esc(awgctl.server_label(t) or k)
        kb = types.InlineKeyboardMarkup(row_width=1)
        kb.add(types.InlineKeyboardButton("➖ Только отключить от бота", callback_data="srv_rm2:%s" % k))
        kb.add(types.InlineKeyboardButton("🧨 Удалить вместе с Amnezia", callback_data="srv_rm3:%s" % k))
        kb.add(types.InlineKeyboardButton("↩️ Отмена", callback_data="srv"))
        if local:
            keep_note = ("• Бот <b>продолжит работать на этом сервере</b> и управлять остальными "
                         "серверами; просто перестанет показывать этот и следить за ним.\n")
        else:
            keep_note = ("• Бот перестанет показывать этот сервер, следить за ним и управлять его "
                         "клиентами; доступ ключа бота на сервере будет отозван.\n")
        dnote = ""
        if awgctl.default_key() == k:
            rest = [o for o in TUNNELS.values() if o.key != k]
            dnote = ("\n⭐ Это сервер по умолчанию: после этого им станет %s." %
                     esc(awgctl.server_label(rest[0]) or rest[0].key))
        safe_edit(chat_id, mid,
                  "🛑 <b>Убрать сервер %s? Выбери как</b>\n\n"
                  "<b>➖ Только отключить</b>\n"
                  "• Конфиги клиентов на сервере <b>НЕ удаляются</b> и продолжают работать — "
                  "VPN у людей не пропадёт.\n"
                  "%s"
                  "• Записи бота (%d конф., сроки, отключённые) сохранятся в архиве.\n\n"
                  "<b>🧨 Удалить вместе с Amnezia</b>\n"
                  "• С сервера снесётся AmneziaWG со всеми клиентами, VPN у них пропадёт. "
                  "Это необратимо; перед выполнением будет ещё одно подтверждение.%s" % (
                      label, keep_note, n, dnote), kb)
    elif head == "srv_rm2":
        k = parts[1] if len(parts) > 1 else ""
        if k not in TUNNELS or servers.is_last(k):
            render_servers(chat_id, mid, note=_no_remove_note(k))
            return
        if k in SRV_BUSY:
            return
        SRV_BUSY.add(k)
        try:
            safe_edit(chat_id, mid, "⏳ Убираю сервер…", types.InlineKeyboardMarkup())
            res = servers.remove_server(STATE, k)
            save_state()
        finally:
            SRV_BUSY.discard(k)
        t = res["tunnel"]
        label = esc(awgctl.server_label(t) or k)
        if res["local"]:
            key_note = "Бот продолжает работать на этом сервере."
        elif res["revoked"]:
            key_note = "Ключ бота на сервере отозван."
        else:
            key_note = ("⚠️ Ключ бота отозвать не удалось (%s). Удали на сервере строку с "
                        "<code>awgbot-remote</code> из <code>/root/.ssh/authorized_keys</code> "
                        "вручную." % esc(res["revoke_error"]))
        render_servers(chat_id, mid, note="✅ Сервер %s убран из бота. Клиенты на нём работают.\n%s\n%s"
                       "Записи бота о клиентах сохранены в архиве (%s)." % (
                           label, key_note, _default_note(res["default"]),
                           "вернутся, если добавить сервер с тем же IP" if not res["local"]
                           else "основной сервер из меню вернуть нельзя, но файл остаётся на диске"))
        notify_admins("➖ Сервер %s убран из бота" % label, except_uid=c.from_user.id)
    elif head == "srv_rm3":
        k = parts[1] if len(parts) > 1 else ""
        t = TUNNELS.get(k)
        if not t or servers.is_last(k):
            render_servers(chat_id, mid, note=_no_remove_note(k))
            return
        local = not awgctl.is_remote(t)
        label = esc(awgctl.server_label(t) or k)
        n = sum(1 for r in STATE["clients"].values() if r.get("tunnel") == k)
        kb = types.InlineKeyboardMarkup(row_width=1)
        try:
            plan = servers.uninstall_plan(k)
        except servers.OldWrapper:
            kb.add(types.InlineKeyboardButton("🔧 Обновить обёртку на сервере", callback_data="srv_upd:%s" % k))
            kb.add(types.InlineKeyboardButton("↩️ Назад", callback_data="srv_rm1:%s" % k))
            safe_edit(chat_id, mid,
                      "🔧 <b>Обёртка на сервере %s старая</b> и не умеет сносить Amnezia. Ничего не "
                      "тронуто. Обнови её — понадобится пароль root один раз, как при добавлении "
                      "сервера, — и повтори удаление." % label, kb)
            return
        except AwgError as e:
            kb.add(types.InlineKeyboardButton("↩️ Назад", callback_data="srv_rm1:%s" % k))
            safe_edit(chat_id, mid, "❌ Не получилось проверить сервер %s: %s\nНичего не тронуто." % (
                label, esc(str(e))), kb)
            return
        what = ["• контейнер <code>amnezia-awg2</code> (%s)" % esc(plan["container"] or "?"),
                "• его образ <code>%s</code>" % esc(plan["image"] or "amnezia-awg2")]
        what += ["• образ <code>%s</code> (прочие теги)" % esc(i) for i in plan["images"]]
        what += ["• каталог <code>%s</code>" % esc(d) for d in plan["dirs"]]
        what += ["• сеть <code>%s</code>" % esc(x) for x in plan["networks"]]
        kb.add(types.InlineKeyboardButton("🧨 Да, снести Amnezia на «%s»" % (awgctl.server_label(t) or k),
                                          callback_data="srv_rm4:%s" % k))
        kb.add(types.InlineKeyboardButton("↩️ Отмена", callback_data="srv"))
        safe_edit(chat_id, mid,
                  "🧨 <b>Удалить Amnezia с сервера %s?</b>\n\nНа сервере (<code>%s</code>) будет удалено:\n%s\n"
                  "• <b>ВСЕ клиенты на этом сервере</b> — их конфиги перестанут работать, "
                  "VPN у людей пропадёт (в боте записей: %d)\n\n"
                  "<b>Это необратимо.</b> Записи бота об этих клиентах тоже удалятся насовсем, "
                  "повторное добавление сервера их не вернёт. Файрвол не меняется.%s%s" % (
                      label, esc(awgctl.host_of(t)), "\n".join(what), n,
                      ("\n\n✅ Бот при этом <b>продолжит работать на этом сервере</b>: его контейнер, "
                       "образ и данные, а также остальные сервисы на сервере (галерея, другие боты, "
                       "базы) не затрагиваются — сносится только Amnezia." if local else ""),
                      ("\n\n⭐ Сервер по умолчанию после этого: %s." % esc(
                          next((awgctl.server_label(o) or o.key) for o in TUNNELS.values() if o.key != k))
                       if awgctl.default_key() == k else "")), kb)
    elif head == "srv_rm4":
        k = parts[1] if len(parts) > 1 else ""
        if k not in TUNNELS or servers.is_last(k):
            render_servers(chat_id, mid, note=_no_remove_note(k))
            return
        if k in SRV_BUSY:
            return
        SRV_BUSY.add(k)
        try:
            safe_edit(chat_id, mid, "⏳ Сношу Amnezia на сервере… это может занять до пары минут.",
                      types.InlineKeyboardMarkup())
            t = TUNNELS[k]
            label = esc(awgctl.server_label(t) or k)
            try:
                res = servers.uninstall_amnezia(STATE, k)
            except servers.OldWrapper:
                render_servers(chat_id, mid, note="🔧 Обёртка на сервере %s старая, ничего не тронуто. "
                               "Открой «➖ Удалить сервер» → сервер → «🧨 Удалить вместе с Amnezia» "
                               "и обнови обёртку." % label)
                return
            except AwgError as e:
                render_servers(chat_id, mid, note="❌ Не получилось: %s\nСервер остался в боте. "
                               "Что именно сделано на сервере, неизвестно — проверь его." % esc(str(e)))
                return
            save_state()
        finally:
            SRV_BUSY.discard(k)
        icons = {"OK": "✅", "SKIP": "▫️", "KEEP": "⚠️", "FAIL": "❌"}
        report = "\n".join("%s %s%s" % (icons[st], esc(n), (" — " + esc(d)) if d else "")
                           for n, st, d in res["steps"])
        if not res["removed"]:
            render_servers(chat_id, mid, note=(
                "❌ <b>Amnezia на сервере %s снести не удалось</b>: контейнер остался, клиенты работают. "
                "Сервер остаётся в боте — можно повторить.\n\n%s" % (label, report)))
            notify_admins("⚠️ Не удалось снести Amnezia на сервере %s" % label, except_uid=c.from_user.id)
            return
        lines = ["%s <b>Amnezia на сервере %s удалена</b>, сервер убран из бота "
                 "(записей клиентов удалено: %d)." % ("✅" if not res["remaining"] else "⚠️", label,
                                                     res["deleted_clients"]), report]
        if res["remaining"]:
            lines.append("\n⚠️ <b>Осталось на сервере:</b>\n" + "\n".join("• " + esc(x) for x in res["remaining"]))
        if res["local"]:
            lines.append("\nБот продолжает работать на этом сервере.")
        elif res["revoked"]:
            lines.append("\nКлюч бота на сервере отозван.")
        else:
            lines.append("\n⚠️ Ключ бота отозвать не удалось (%s). Удали на сервере строку с "
                         "<code>awgbot-remote</code> из <code>/root/.ssh/authorized_keys</code> "
                         "вручную." % esc(res["revoke_error"]))
        lines.append(_default_note(res["default"]))
        render_servers(chat_id, mid, note="\n".join(lines))
        notify_admins("🧨 Сервер %s убран из бота, Amnezia на нём удалена" % label, except_uid=c.from_user.id)
    elif head == "srv_upd":
        k = parts[1] if len(parts) > 1 else ""
        t = TUNNELS.get(k)
        if not t or not awgctl.is_remote(t):
            render_servers(chat_id, mid, note="Этот сервер убрать нельзя.")
            return
        user = t.ssh.split("@")[0]
        target = "%s@%s%s" % (user, awgctl.host_of(t), (":%d" % t.ssh_port) if t.ssh_port not in (0, 22) else "")
        PENDING[uid] = {"what": "srv_pass", "mid": mid, "at": time.time(), "target": target,
                        "name": t.server or k, "flag": t.flag or "", "update": True}
        _srv_prompt(chat_id, mid, "🔧 <b>Обновляю обёртку на %s</b>\n\nПришли <b>пароль</b> пользователя %s "
                    "на сервере.\n\n🔒 Сообщение с паролем я сразу удалю. Пароль нужен один раз и не "
                    "сохраняется ни в файлах, ни в журнале. Клиенты и настройки не меняются." % (
                        esc(awgctl.server_label(t) or k), esc(user)))


def add_local_server(uid, chat_id, mid, name, flag) -> None:
    """«➕» на собственный адрес бота: без SSH и пароля, через docker.sock."""
    safe_edit(chat_id, mid, "⏳ <b>Добавляю сервер %s</b>\n\nИщу контейнер на этом сервере…" % esc(name),
              types.InlineKeyboardMarkup())
    host = servers.SELF_IP or servers.MAIN_IP
    try:
        res = servers.add_local(name, flag)
    except AwgError as e:
        kb = types.InlineKeyboardMarkup(row_width=2)
        kb.row(types.InlineKeyboardButton("🔁 Заново", callback_data="srv_add"),
               types.InlineKeyboardButton("🖥 Серверы", callback_data="srv"))
        safe_edit(chat_id, mid, "❌ <b>Сервер не добавлен</b>\n%s" % e, kb)
        return
    t = res["tunnel"]
    arch = servers.find_archive(host) if host else None
    arch = arch or servers.find_archive(t.key)
    restored = 0
    if arch and arch[1].get("key") == t.key:
        restored = servers.restore_state(STATE, *arch)
        if restored:
            save_state()
    render_servers(chat_id, mid, note=(
        "✅ <b>Сервер %s добавлен как локальный</b>\nAmneziaWG: порт %d, пиров %d. "
        "SSH не использовался.%s" % (
            esc(awgctl.server_label(t) or t.key), res["port"], res["peers"],
            ("\nВернул записи бота о %d конф." % restored) if restored else "")))
    notify_admins("➕ Добавлен сервер %s" % esc(awgctl.server_label(t) or t.key), except_uid=uid)


def server_dialog(m, p: dict) -> None:
    """Шаги «➕ Добавить сервер». Сообщение с паролем удаляется сразу, пароль
    живёт только в локальной переменной на время подключения."""
    uid, chat_id, mid = m.from_user.id, m.chat.id, p.get("mid")
    what = p["what"]
    text = m.text or ""
    if what == "srv_install":
        # ждали кнопку, а пришёл текст (может, снова пароль) — удаляем и забываем всё
        p.pop("password", None)
        p.clear()
        try:
            bot.delete_message(chat_id, m.message_id)
        except Exception:
            pass
        m.text = None
        render_servers(chat_id, mid, note="Установка отменена — пароль забыт.")
        return
    if what == "srv_pass":
        try:
            bot.delete_message(chat_id, m.message_id)
        except Exception:
            pass
        m.text = None
    if time.time() - p.get("at", 0) > SRV_DIALOG_TTL:
        text = None
        render_servers(chat_id, mid, note="⌛ Диалог добавления устарел — начни заново.")
        return
    try:
        if what == "srv_host":
            user, host, port = servers.parse_target(text)
            servers.refresh_self_ip()        # свой адрес мог смениться — проверить заново
            local = servers.is_self(host)
            if (local and servers.local_server()) or servers.find_by_host(host):
                raise AwgError("Сервер <code>%s</code> уже в боте" % host)
            geo = None
            if not local:
                try:
                    geo = geoip.lookup(host)
                except Exception:
                    geo = None
            p.update(what="srv_name", target=text.strip(), host=host, local=local, geo=geo)
            PENDING[uid] = p
            _ask_name(chat_id, mid, p)
        elif what == "srv_name":
            name = text.strip()[:32]
            if not name or "<" in name or ">" in name:
                raise AwgError("Нужно короткое название без угловых скобок")
            p.update(what="srv_flag", name=name)
            PENDING[uid] = p
            _ask_flag(chat_id, mid, p)
        elif what == "srv_flag":
            flag = text.strip()
            flag = "" if flag in ("-", "—") else flag
            if len(flag) > 8 or " " in flag or "<" in flag:
                raise AwgError("Флаг — один эмодзи или «-»")
            _flag_chosen(uid, chat_id, mid, p, flag)
        elif what == "srv_pass":
            password, text = text, None
            target, name, flag, upd = p["target"], p["name"], p["flag"], bool(p.get("update"))
            p.clear()
            if not password:
                raise AwgError("Пустой пароль")
            try:
                run_add_server(uid, chat_id, mid, target, password, name, flag, upd=upd)
            finally:
                password = None
    except AwgError as e:
        if what == "srv_pass":
            kb = types.InlineKeyboardMarkup(row_width=2)
            kb.row(types.InlineKeyboardButton("🔁 Заново", callback_data="srv_add"),
                   types.InlineKeyboardButton("🖥 Серверы", callback_data="srv"))
            safe_edit(chat_id, mid, "❌ <b>Сервер не добавлен</b>\n%s%s" % (e, rollback_note(e)), kb)
        else:
            PENDING[uid] = p                     # тот же шаг ещё раз
            bot.reply_to(m, "❌ %s" % e)


@bot.message_handler(commands=["cancel"])
def cmd_cancel(m):
    if not is_admin(m.from_user.id):
        return
    p = PENDING.pop(m.from_user.id, None)
    DRAFTS.pop(m.from_user.id, None)
    if p and p.get("mid"):
        show_menu(m.chat.id, p["mid"], text="Отменено.")
    else:
        show_menu(m.chat.id)


# --------------------------------------------------------------------------
# текстовый ввод
# --------------------------------------------------------------------------

@bot.message_handler(func=lambda m: True, content_types=["text"])
def on_text(m):
    uid = m.from_user.id
    if not is_admin(uid):
        return
    p = PENDING.pop(uid, None)
    if not p:
        show_menu(m.chat.id)
        return
    if p["what"].startswith("srv_"):
        server_dialog(m, p)
        return
    value = m.text.strip()[:48]
    if not value:
        bot.reply_to(m, "Пустое имя не годится.")
        return

    if p["what"] == "name":
        tkey = p["tunnel"]
        try:
            ip = awgctl.next_free_ip(tkey)
        except AwgError as e:
            bot.reply_to(m, "❌ %s" % esc(e))
            return
        DRAFTS[uid] = {"tunnel": tkey, "name": value, "ip": ip}
        bot.send_message(
            m.chat.id,
            "Имя: <b>%s</b>, адрес <code>%s</code>.\n\n"
            "<b>На какой срок выдаём?</b>\nДень выдачи считается первым, отключение — "
            "в полночь по Москве. По истечении конфиг отключится сам, но не удалится: "
            "включить обратно можно одной кнопкой, пересылать человеку ничего не "
            "придётся." % (esc(value), ip),
            reply_markup=period_keyboard("newper:%s" % tkey),
        )

    elif p["what"] == "days":
        try:
            days = int(value.strip())
            if days < 0 or days > 3650:
                raise ValueError
        except ValueError:
            bot.reply_to(m, "Нужно целое число дней от 0 до 3650. 0 — без ограничения.")
            return
        target = p.get("target")
        if target == "new":
            draft = DRAFTS.get(uid)
            if not draft:
                bot.send_message(m.chat.id, "Заготовка потерялась — начни заново: /menu")
                return
            draft["days"] = days
            ask_format(m.chat.id, draft["tunnel"], draft)
        elif target == "enable":
            enable_with_term(m.chat.id, None, p["tunnel"], p["short"], days, uid)
        else:
            apply_term(m.chat.id, None, p["tunnel"], p["short"], days, uid)

    elif p["what"] == "rename":
        try:
            awgctl.rename_client(p["tunnel"], p["pub"], value)
        except AwgError as e:
            bot.reply_to(m, "❌ %s" % esc(e))
            return
        if p["pub"] in STATE["clients"]:
            STATE["clients"][p["pub"]]["name"] = value
            save_state()
        bot.send_message(m.chat.id, "✅ Переименован в «%s»" % esc(value),
                         reply_markup=main_menu(uid))
        notify_admins("✏️ %s переименовал конфиг в «%s»"
                      % (esc(admin_label(uid)), esc(value)), except_uid=uid)


# --------------------------------------------------------------------------

# --------------------------------------------------------------------------
# сторож: конфиги правят и мимо бота — приложением AmneziaVPN или руками
# --------------------------------------------------------------------------

def check_terms() -> None:
    """Срок вышел — гасим, остались сутки — предупреждаем. Вызывается на старте и
    каждым кругом сторожа, поэтому простой бота ничего не ломает: он просто
    догонит все просроченные конфиги при следующем запуске."""
    now = time.time()
    expired, soon = [], []
    for pub, rec in list(STATE["clients"].items()):
        exp = rec.get("expires")
        if not exp:
            continue
        tkey = rec.get("tunnel")
        if tkey not in TUNNELS:
            continue
        if pub in awgctl.disabled_of(tkey):
            continue                      # уже отключён — трогать нечего
        if now >= exp:
            try:
                awgctl.disable_client(tkey, pub, rec.get("name", ""), reason="term")
            except AwgError as e:
                log.warning("срок %s: не удалось отключить %s: %s", tkey, rec.get("name"), e)
                continue
            rec.pop("warned", None)
            expired.append(rec)
        elif exp - now <= 86400 and not rec.get("warned"):
            rec["warned"] = True
            soon.append(rec)
    if expired or soon:
        save_state()
    if expired:
        notify_admins("⏸ <b>Отключены по истечении срока</b>\n" + "\n".join(
            "• «%s» (<code>%s</code>, %s)" % (esc(r["name"]), r["ip"],
                                              esc(awgctl.tunnel_title(TUNNELS[r["tunnel"]])))
            for r in expired) + "\n\nКлючи и адреса сохранены: включить обратно — "
            "кнопка в карточке, пересылать человеку ничего не нужно.")
    if soon:
        notify_admins("⏳ <b>Завтра заканчивается срок</b>\n" + "\n".join(
            "• «%s» (<code>%s</code>) — %s" % (esc(r["name"]), r["ip"],
                                               esc(awgctl.human_expiry(r["expires"])))
            for r in soon) + "\n\nПродлить — кнопка «⏳ Срок» в карточке.")


def monitor_cfg() -> dict:
    return monitor.merge_config(STATE.get("monitor"))


def monitored_tunnels() -> list[str]:
    """По одному туннелю на сервер: мониторинг следит за сервером и его
    контейнером, а не за каждым туннелем по отдельности. Первый туннель —
    основной сервер, его состояние лежит в прежнем monitor_state.json."""
    keys, seen = [], set()
    for k, t in list(TUNNELS.items()):
        sk = (t.ssh, t.ssh_port)
        if sk in seen:
            continue
        seen.add(sk)
        keys.append(k)
    return keys


def monitor_state_path(tkey: str) -> str:
    """Файл состояния мониторинга сервера. Старое имя monitor_state.json — только у
    основного (локального) сервера awg2; у остальных — monitor_state.<ключ>.json,
    чтобы при его удалении состояние чужого сервера не унаследовал первый в списке."""
    if tkey == servers.LOCAL_KEY:
        return MONITOR_STATE_PATH
    return os.path.join(BASE, "monitor_state.%s.json" % tkey)


def monitor_cfg_for(tkey: str, cfg: dict | None = None) -> dict:
    """Общие настройки мониторинга + контейнер, порт и название сервера туннеля."""
    cfg = dict(cfg or monitor_cfg())
    t = TUNNELS[tkey]
    cfg["container"] = t.container
    cfg["iface"] = t.iface
    cfg["tool"] = t.tool
    try:
        cfg["expected_port"] = (t.port if awgctl.server_unavailable(t)
                                else awgctl.listen_port(t))
    except Exception:
        cfg["expected_port"] = t.port
    cfg["server"] = awgctl.server_label(t) if len(monitored_tunnels()) > 1 else ""
    cfg["tcp_port"] = (t.ssh_port or 22) if awgctl.is_remote(t) else 22
    return cfg


def _ru_state_text(r) -> str:
    if r.ru_alarm:
        return "❌ недоступен из РФ" if r.ru_cause == "tcp" else "❌ отказ из РФ"
    if r.ru_api_alarm:
        return "⚠️ проверка из РФ не работает (check-host не отвечает)"
    return "✅ без жёстких отказов"


def render_monitor(chat_id, mid, note: str = "") -> None:
    cfg = monitor_cfg()
    keys = monitored_tunnels()
    rt = monitor.load_runtime(monitor_state_path(keys[0]))
    loc = "вкл., каждые %d с" % cfg["local_interval_sec"] if cfg["local_enabled"] else "выкл."
    ru = "вкл., каждые %d мин" % (cfg["ru_interval_sec"] // 60) if cfg["ru_enabled"] else "выкл."
    nodes = cfg["ru_nodes"] or ["все российские с API"]
    node_s = ", ".join(n.split(".")[0] if isinstance(n, str) else str(n) for n in nodes)
    thr = "все ноды" if cfg["ru_threshold"] == "all" else "большинство нод"
    local_state = {"ok": "✅ в порядке", "missing": "❌ контейнера нет",
                   "stopped": "❌ не запущен", "iface_down": "❌ интерфейс лежит",
                   "bad_port": "⚠️ другой порт", "unreachable": "❌ сервер недоступен",
                   "check_failed": "⚠️ проверка не отработала"}.get(rt.local_health, rt.local_health)
    ru_state = "❌ отказ из РФ" if rt.ru_alarm else "✅ без жёстких отказов"
    cfg = monitor_cfg_for(keys[0], cfg)        # порт — именно этого сервера, не общий 46102
    host_port = "%s:%s" % (awgctl.host_of(TUNNELS[keys[0]]), cfg["expected_port"])
    if len(keys) > 1:
        lstates, rstates, hps = [], [], []
        for k in keys:
            t = TUNNELS[k]
            r = monitor.load_runtime(monitor_state_path(k))
            name = esc(awgctl.server_label(t) or k)
            ls = {"ok": "✅ в порядке", "missing": "❌ контейнера нет",
                  "stopped": "❌ не запущен", "iface_down": "❌ интерфейс лежит",
                  "bad_port": "⚠️ другой порт",
                  "unreachable": "❌ сервер недоступен",
                  "check_failed": "⚠️ проверка не отработала"}.get(r.local_health, r.local_health)
            lstates.append("%s — %s" % (name, ls))
            rstates.append("%s — %s" % (name, _ru_state_text(r)))
            hps.append("%s:%s" % (awgctl.host_of(t), t.port))
        local_state = "\n" + "\n".join(lstates)
        ru_state = "\n" + "\n".join(rstates)
        host_port = ", ".join(hps)
    txt = (
        "📡 <b>Мониторинг туннеля</b>\n\n"
        "Оповещения приходят только владельцу и только при <b>смене состояния</b> "
        "(без повторов). После восстановления — сообщение с длительностью простоя.\n\n"
        "<b>Локально</b> (контейнер, рестарты, awg0, порт) — %s\n"
        "Сейчас: %s\n\n"
        "<b>Из России</b> (check-host.net UDP %s) — %s\n"
        "Ноды: %s. Тревога, если %s не проходят %s замера подряд.\n"
        "Сейчас: %s\n\n"
        "⚠️ UDP-зонд — это не рукопожатие AWG. При включённом DisableCookies сервер "
        "молчит на посторонний пакет, и таймаут сам по себе аварией не считается. "
        "Тревога только на жёсткий сетевой отказ (connection refused и т.п.)."
        % (loc, local_state, host_port, ru,
           esc(node_s), thr, cfg["ru_consecutive"], ru_state)
    )
    if note:
        txt += "\n\n" + note
    kb = types.InlineKeyboardMarkup(row_width=1)
    kb.add(types.InlineKeyboardButton(
        "Локальная проверка: %s" % ("✅ вкл." if cfg["local_enabled"] else "☑️ выкл."),
        callback_data="mon:toggle:local"))
    kb.add(types.InlineKeyboardButton(
        "Проверка из РФ: %s" % ("✅ вкл." if cfg["ru_enabled"] else "☑️ выкл."),
        callback_data="mon:toggle:ru"))
    kb.add(types.InlineKeyboardButton(
        "Порог РФ: %s" % thr,
        callback_data="mon:threshold"))
    kb.add(types.InlineKeyboardButton("🔄 Проверить сейчас", callback_data="mon:now"))
    settings_back(kb)
    safe_edit(chat_id, mid, txt, kb)


def route_monitor(c, chat_id, mid, parts):
    bot.answer_callback_query(c.id)
    action = parts[1] if len(parts) > 1 else ""
    cfg = monitor_cfg()
    if action == "toggle":
        what = parts[2] if len(parts) > 2 else ""
        if what == "local":
            cfg["local_enabled"] = not cfg["local_enabled"]
        elif what == "ru":
            cfg["ru_enabled"] = not cfg["ru_enabled"]
        STATE["monitor"] = cfg
        save_state()
        render_monitor(chat_id, mid)
        return
    if action == "threshold":
        cfg["ru_threshold"] = "all" if cfg["ru_threshold"] != "all" else "most"
        STATE["monitor"] = cfg
        save_state()
        render_monitor(chat_id, mid)
        return
    if action == "now":
        note = run_monitor_once(force=True)
        render_monitor(chat_id, mid, note=note)
        return
    render_monitor(chat_id, mid)


def _docker_run(argv):
    import subprocess
    try:
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           text=True, timeout=25)
        return p.stdout, p.stderr, p.returncode
    except Exception as e:
        return "", str(e), 1


def _dispatch_alerts(alerts, rt: monitor.Runtime) -> None:
    uid = STATE.get("owner")
    if not uid:
        log.warning("мониторинг: нет owner, оповещение некуда отправить")
        return
    for al in alerts:
        mid = al.edit_message_id
        if al.kind == "recover" and mid:
            try:
                bot.edit_message_text(
                    "<s>Снято: неисправность устранена.</s>\n\n" + al.text,
                    uid, mid)
            except Exception:
                pass
        try:
            msg = bot.send_message(uid, al.text)
            new_id = getattr(msg, "message_id", None)
        except Exception as e:
            log.warning("мониторинг: не отправилось владельцу: %s", e)
            new_id = None
        if al.key == "local":
            rt.local_msg_id = new_id if al.kind == "fail" else None
        elif al.key == "ru":
            rt.ru_msg_id = new_id if al.kind == "fail" else None
        elif al.key == "ru_api":
            rt.ru_api_msg_id = new_id if al.kind == "fail" else None


def run_monitor_once(force: bool = False, now: float | None = None) -> str:
    """Один такт проверок по всем серверам. Возвращает краткий отчёт."""
    now = time.time() if now is None else now
    base = monitor_cfg()
    keys = monitored_tunnels()
    notes = []
    for k in keys:
        try:
            n = _monitor_tunnel_once(k, base, force, now)
        except Exception:
            log.error("мониторинг %s споткнулся: %s", k, traceback.format_exc())
            n = "сбой"
        if n:
            label = awgctl.server_label(TUNNELS[k]) if len(keys) > 1 else ""
            notes.append(("%s: %s" % (label, n)) if label else n)
    return "\n".join(notes) if notes else "проверки не проводились (выключены или рано)."


RU_RETRY_SEC = 120
# check-host отвечает 500 на второй check-udp с того же адреса сразу следом,
# поэтому проверки разных серверов разносим минимум на столько секунд
RU_SPACING_SEC = 40
_LAST_RU_CALL = [0.0]


RU_TCP_GAP_SEC = 10             # пауза между check-udp и check-tcp одного сервера


def _monitor_tunnel_once(tkey: str, base: dict, force: bool, now: float) -> str:
    started = time.time()
    t = TUNNELS[tkey]

    def gone() -> bool:
        """Сервер убрали во время такта: ничего больше не пишем и не шлём."""
        return TUNNELS.get(tkey) is not t or servers.removed_since(tkey, started)

    path = monitor_state_path(tkey)
    rt = monitor.load_runtime(path)
    due_local = base["local_enabled"] and (force or now - (rt.last_local_ts or 0) >= base["local_interval_sec"])
    due_ru = base["ru_enabled"] and (force or now - (rt.last_ru_ts or 0) >= base["ru_interval_sec"])
    if not (due_local or due_ru):
        return ""
    # порт берём из живого конфига, если туннель читается
    cfg = monitor_cfg_for(tkey, base)
    host = awgctl.host_of(t)
    runner = (lambda argv: awgctl.remote_run(t, argv)) if awgctl.is_remote(t) else _docker_run
    notes = []
    if due_local:
        snap = monitor.probe_local(runner, cfg)
        if gone():
            return ""
        alerts = monitor.tick_local(now, cfg, rt, snap)
        _dispatch_alerts(alerts, rt)
        health = monitor.local_health(snap, cfg["expected_port"])
        notes.append("локально: %s, порт %s, рестартов %s" % (
            health, snap.listen_port or "—", snap.restart_count))
    if due_ru:
        gap = RU_SPACING_SEC - (time.time() - _LAST_RU_CALL[0])
        if gap > 0:
            if force:
                time.sleep(gap)
            else:
                due_ru = False          # соседний сервер только что проверялся — на следующем такте
    if due_ru:
        _LAST_RU_CALL[0] = time.time()
        nodes = None
        udp, tcp, ping, udp_err, tcp_err, ping_err = None, None, None, None, None, None
        try:
            nodes = monitor.resolve_ru_nodes(cfg)
            udp = monitor.run_ru_check(host, int(cfg["expected_port"]), nodes)
        except Exception as e:
            udp_err = e
            log.warning("проверка из РФ (udp) не удалась (%s): %s", tkey, e)
        if cfg.get("ru_tcp_enabled", True):
            # ping + tcp (SSH-порт): UDP к AWG при DisableCookies всегда «молчит»,
            # по нему блокировку IP не увидеть. Тревога — только если ни одна нода
            # не достучалась ни по ICMP, ни по TCP (см. ru_ip_blocked).
            try:
                if nodes is None:
                    nodes = monitor.resolve_ru_nodes(cfg)
                if udp is not None:
                    time.sleep(RU_TCP_GAP_SEC)
                ping = monitor.run_ru_check(host, 0, nodes, kind="ping")
            except Exception as e:
                ping_err = e
                log.warning("проверка из РФ (ping) не удалась (%s): %s", tkey, e)
            try:
                if nodes is None:
                    nodes = monitor.resolve_ru_nodes(cfg)
                if udp is not None or ping is not None:
                    time.sleep(RU_TCP_GAP_SEC)
                tcp = monitor.run_ru_check(host, int(cfg["tcp_port"]), nodes, kind="tcp")
            except Exception as e:
                tcp_err = e
                log.warning("проверка из РФ (tcp) не удалась (%s): %s", tkey, e)
        _LAST_RU_CALL[0] = time.time()
        if gone():
            return ""
        if udp is None and tcp is None and ping is None:
            err = udp_err or tcp_err or ping_err or "нет ответа"
            _dispatch_alerts(monitor.tick_ru_api(now, cfg, rt, str(err)), rt)
            notes.append("РФ: сбой запроса (%s)" % err)
            # сбой API — не повод долбить check-host каждые 5 секунд: следующая
            # попытка через RU_RETRY_SEC, а не на следующем такте цикла
            rt.last_ru_ts = now - base["ru_interval_sec"] + RU_RETRY_SEC
        else:
            alerts = monitor.tick_ru(now, cfg, rt, udp or {}, host, tcp, ping)
            _dispatch_alerts(alerts, rt)
            failed = monitor.ru_hard_fail(udp, cfg["ru_threshold"]) if udp else False
            blocked = monitor.ru_ip_blocked(tcp, ping, cfg["ru_threshold"])
            notes.append("РФ: %s, нод %d, серия отказов %d%s" % (
                "жёсткий отказ" if failed else "IP недоступен" if blocked else "без жёстких отказов",
                len(udp or tcp or ping or {}), rt.ru_fail_streak,
                " (check-udp не отвечает, запасной путь)" if udp is None else ""))
    if gone():
        return ""
    monitor.save_runtime(path, rt)
    return "; ".join(notes)


PIDS_WARN_FRAC = 0.8            # предупредить, когда занято больше 80% лимита процессов
PIDS_CHECK_SEC = 60
_PIDS = {"last": 0.0, "warned": False}


def pids_usage(base: str = "/sys/fs/cgroup") -> tuple[int, int] | None:
    """(занято, лимит) процессов контейнера бота по cgroup v2; None, если лимита нет."""
    try:
        with open(os.path.join(base, "pids.current")) as f:
            cur = int(f.read().strip())
        with open(os.path.join(base, "pids.max")) as f:
            raw = f.read().strip()
        return (cur, int(raw)) if raw.isdigit() else None
    except (OSError, ValueError):
        return None


def check_pids_once(now: float | None = None, base: str = "/sys/fs/cgroup") -> str:
    """Один раз предупредить владельца, если процессы контейнера бота на исходе
    (так когда-то накопились зомби от ssh и бот перестал запускать docker/ssh)."""
    now = time.time() if now is None else now
    if now - _PIDS["last"] < PIDS_CHECK_SEC:
        return ""
    _PIDS["last"] = now
    use = pids_usage(base)
    if not use:
        return ""
    cur, lim = use
    if cur >= lim * PIDS_WARN_FRAC and not _PIDS["warned"]:
        uid = STATE.get("owner")
        if not uid:
            return ""
        _PIDS["warned"] = True
        text = ("⚠️ <b>В контейнере бота заканчиваются процессы</b>\n"
                "Занято %d из %d. Обычно это «зомби»-процессы; когда лимит выберется, бот "
                "не сможет запускать docker и ssh, и проверки начнут ложно ругаться. "
                "Поможет перезапуск бота." % (cur, lim))
        try:
            bot.send_message(uid, text)
        except Exception as e:
            log.warning("предупреждение о процессах не отправилось: %s", e)
        return text
    if cur < lim * 0.6:
        _PIDS["warned"] = False
    return ""


def monitor_loop():
    """Короткий сон, чтобы интервалы 60 с / 15 мин соблюдались независимо
    от сторожа целостности (у того пауза 10 минут)."""
    while True:
        time.sleep(5)
        try:
            check_pids_once()
        except Exception:
            log.error("проверка процессов споткнулась: %s", traceback.format_exc())
        try:
            run_monitor_once(force=False)
        except Exception:
            log.error("мониторинг споткнулся: %s", traceback.format_exc())


def watch_loop():
    """Раз в WATCH_PERIOD сверяет туннели и молчит, пока всё в порядке.

    Ловит две беды: приложение AmneziaVPN при «Сохранить» переписывает конфиг и
    clientsTable целиком и может выкинуть чужих пиров (инцидент 06.08.2026), а
    правка руками — оставить пира только в памяти интерфейса. Про пропажу
    конфига, выданного ботом, владелец узнаёт раньше, чем про неё расскажет
    человек, у которого перестал работать VPN.
    """
    known: dict[str, set] = {}
    while True:
        time.sleep(WATCH_PERIOD)
        try:
            check_terms()
        except Exception:
            log.error("проверка сроков: %s", traceback.format_exc())
        try:
            for tkey in list(TUNNELS):
                t_started = time.time()
                try:
                    r = awgctl.integrity(tkey)
                    clients = awgctl.list_clients(tkey)
                    if tkey not in TUNNELS or servers.removed_since(tkey, t_started):
                        continue                  # сервер убрали во время круга
                    awgctl.record_seen(tkey, clients)
                    keys = {c["pub"] for c in clients}
                except (AwgError, KeyError) as e:
                    log.warning("сторож: %s недоступен: %s", tkey, e)
                    continue
                if not keys:
                    # пустой ответ туннеля — почти наверняка сбой чтения, а не
                    # исчезновение всех пиров; молчим до следующего круга
                    log.warning("сторож: %s вернул пустой список, пропускаю", tkey)
                    continue
                mine = {p for p, rec in STATE["clients"].items() if rec.get("tunnel") == tkey}
                # отключённые сняты с сервера намеренно — это не пропажа
                lost = mine - keys - set(awgctl.disabled_of(tkey))
                if lost:
                    names = ", ".join("«%s»" % STATE["clients"][p]["name"] for p in lost)
                    notify_admins(
                        "🚨 <b>С сервера пропали конфиги, выданные ботом</b>\n%s: %s\n\n"
                        "Скорее всего, кто-то сохранил туннель из приложения AmneziaVPN. "
                        "Снимки лежат в <code>/services/awgbot/data/backups/</code>."
                        % (esc(awgctl.tunnel_title(TUNNELS[tkey])), esc(names)))
                    for p in lost:
                        STATE["clients"].pop(p, None)
                    save_state()
                    awgctl.audit("WATCH lost %s: %s" % (tkey, ",".join(sorted(lost))))
                prev = known.get(tkey)
                if prev is not None and not r["ok"] and prev != _health_fingerprint(r):
                    notify_admins(
                        "⚠️ <b>Расхождение на туннеле</b> %s\n"
                        "файл %d · в памяти %d · в clientsTable %d\n"
                        "Загляни в «Проверка целостности»."
                        % (esc(r["title"]), r["file"], r["runtime"], r["table"]))
                known[tkey] = _health_fingerprint(r)
        except Exception:
            log.error("сторож споткнулся: %s", traceback.format_exc())


def _health_fingerprint(r: dict) -> tuple:
    return (r["file"], r["runtime"], r["table"], len(r["file_not_runtime"]),
            len(r["runtime_not_file"]), len(r["file_not_table"]))


def single_instance() -> None:
    """Второй запущенный бот воюет с первым за очередь обновлений Telegram и
    затирает его state.json. Пускаем ровно один."""
    global _INSTANCE_LOCK
    _INSTANCE_LOCK = open(os.path.join(BASE, "bot.lock"), "w")
    try:
        fcntl.flock(_INSTANCE_LOCK, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        raise SystemExit("Бот уже запущен (есть блокировка на bot.lock) — второй экземпляр не нужен")
    _INSTANCE_LOCK.write("%d\n" % os.getpid())
    _INSTANCE_LOCK.flush()


def main():
    os.makedirs(BASE, exist_ok=True)
    os.makedirs(awgctl.BACKUP_DIR, exist_ok=True)
    single_instance()
    try:
        servers.init_servers()
    except Exception:
        log.error("servers.json: %s — работаю со встроенным списком", traceback.format_exc())
    try:
        servers.ensure_self_ip(refresh=True)
    except Exception:
        log.error("свой адрес не определён: %s", traceback.format_exc())
    save_state()
    # снять живые рукопожатия сразу, не дожидаясь первого круга сторожа: если
    # контейнер туннеля перезапустится раньше, эти времена уже не восстановить
    for tkey in list(TUNNELS):
        try:
            awgctl.record_seen(tkey, awgctl.list_clients(tkey))
        except AwgError as e:
            log.warning("не удалось снять активность %s при старте: %s", tkey, e)
    # догнать сроки, которые вышли, пока бот лежал
    try:
        check_terms()
    except Exception:
        log.error("проверка сроков при старте: %s", traceback.format_exc())
    try:
        awgctl.make_backup("bot-start")
    except Exception:
        log.error("бэкап при старте: %s", traceback.format_exc())
    log.info("Бот запущен. admins=%s claim_code=%s", STATE["admins"], STATE["claim_code"])
    threading.Thread(target=watch_loop, daemon=True, name="watch").start()
    threading.Thread(target=monitor_loop, daemon=True, name="monitor").start()
    for a in STATE["admins"]:
        try:
            bot.send_message(a, "♻️ Бот перезапущен.", reply_markup=main_menu(a))
        except Exception:
            pass
    bot.infinity_polling(timeout=30, long_polling_timeout=30, skip_pending=True)


if __name__ == "__main__":
    main()
