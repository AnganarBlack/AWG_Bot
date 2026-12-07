# -*- coding: utf-8 -*-
"""Декодер/кодер нативного формата AmneziaVPN (vpn://...).

Формат: "vpn://" + base64url(qCompress(json))
qCompress = 4 байта big-endian (длина распакованного) + zlib.compress(...)
"""
import base64
import json
import struct
import sys
import zlib

sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def decode(text):
    text = text.strip()
    if text.startswith("vpn://"):
        text = text[6:]
    text = text.replace("-", "+").replace("_", "/")
    text += "=" * (-len(text) % 4)
    raw = base64.b64decode(text)
    try:
        data = zlib.decompress(raw[4:])
    except zlib.error:
        data = raw
    return json.loads(data.decode("utf-8"))


def encode(obj):
    data = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    packed = struct.pack(">I", len(data)) + zlib.compress(data, 8)
    b64 = base64.b64encode(packed).decode("ascii")
    b64 = b64.replace("+", "-").replace("/", "_").rstrip("=")
    return "vpn://" + b64


if __name__ == "__main__":
    src = open(sys.argv[1], "r", encoding="utf-8").read()
    obj = decode(src)
    print(json.dumps(obj, ensure_ascii=False, indent=2))
