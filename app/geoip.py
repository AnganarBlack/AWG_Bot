# -*- coding: utf-8 -*-
"""Страна и флаг сервера по IP — подсказка в «➕ Добавить сервер».

Быстрый запрос к ip-api.com (на русском), запасной — ipwho.is. Таймаут ~4 с на
источник; нет сети, частный/служебный адрес, непонятный ответ — просто None,
диалог добавления идёт как раньше (флаг вводится руками).
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket

TIMEOUT = 4
IP_API = "http://ip-api.com/json/%s?fields=status,country,countryCode&lang=ru"
IPWHO = "https://ipwho.is/%s?lang=ru"
_CC = re.compile(r"^[A-Za-z]{2}$")


def flag_emoji(cc: str) -> str:
    """«NL» → 🇳🇱 (два региональных индикатора). Не код страны — пусто."""
    cc = (cc or "").strip()
    if not _CC.match(cc):
        return ""
    return "".join(chr(0x1F1E6 + ord(ch) - ord("A")) for ch in cc.upper())


def resolve(host: str) -> str:
    """Имя → IPv4 (адрес возвращается как есть). Не вышло — пусто."""
    host = (host or "").strip()
    try:
        return str(ipaddress.IPv4Address(host))
    except ValueError:
        pass
    try:
        return socket.gethostbyname(host)
    except (OSError, UnicodeError):
        return ""


def is_public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global and not a.is_multicast


def _get_json(url: str, timeout: float) -> dict:
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": "awgbot/geoip"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read(16384).decode("utf-8", "replace"))


def _norm(cc, country) -> dict | None:
    cc = str(cc or "").strip().upper()
    if not _CC.match(cc):
        return None
    country = str(country or "").strip()[:32] or cc
    return {"cc": cc, "country": country, "flag": flag_emoji(cc)}


def lookup(host: str, get_json=None, timeout: float = TIMEOUT) -> dict | None:
    """{"cc": "NL", "country": "Нидерланды", "flag": "🇳🇱", "ip": ...} или None."""
    get_json = get_json or _get_json
    ip = resolve(host)
    if not ip or not is_public(ip):
        return None
    try:
        d = get_json(IP_API % ip, timeout)
        if isinstance(d, dict) and d.get("status") == "success":
            r = _norm(d.get("countryCode"), d.get("country"))
            if r:
                r["ip"] = ip
                return r
    except Exception:
        pass
    try:
        d = get_json(IPWHO % ip, timeout)
        if isinstance(d, dict) and d.get("success") is not False:
            r = _norm(d.get("country_code"), d.get("country"))
            if r:
                r["ip"] = ip
                return r
    except Exception:
        pass
    return None
