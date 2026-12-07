# -*- coding: utf-8 -*-
"""Мульти-QR в формате приложения AmneziaVPN и сборка анимированного GIF.

Формат сверен с amnezia-client (dev), client/core/utils/qrCodeUtils.cpp и
importController::parseQrCodeChunk / extractConfigFromQr:

* Официальный экспорт конфига кладёт в серию QR **сжатые байты**
  qCompress(JSON) — те же, что стоят после ``vpn://`` в base64url.
  Сканнер склеивает чанки и делает qUncompress, получая JSON.
* Каждый кадр — base64url (без «=») от записи QDataStream:
  qint16 magic=1984, quint8 total, quint8 chunk_id, QByteArray данных.
* Размер полезной нагрузки чанка — 850 байт (``k = 850``).
* QR: qrcodegen, ECC LOW, текст = base64url чанка.
* Все кадры одной серии — одной версии QR (по самому длинному чанку,
  ``fit=False``), поэтому число модулей и размер картинки совпадают.
  Нарезка по 850 байт как в официальном экспорте не меняется: клиент
  склеивает чанки по ``chunk_id``, а не по фиксированной длине.

Склейка чанков и ``vpn://`` + base64url(собранные_байты) должна дать
исходную ссылку байт-в-байт (без хвостовых «=», как в экспорте Amnezia).
"""
from __future__ import annotations

import base64
import io
import math
import struct
from dataclasses import dataclass

# qrCodeUtils.h: constexpr const qint16 qrMagicCode = 1984;
QR_MAGIC = 1984
# qrCodeUtils.cpp: double k = 850;
QR_CHUNK_SIZE = 850
# Как в generateQrCode: QrCode::Ecc::LOW
QR_ECC = "L"
# ~1 кадр в секунду, как просил заказчик (удобно держать камеру).
FRAME_DURATION_MS = 1000

# Нижняя граница картинки: плотный QR версии ~25–30 должен быть крупным,
# чтобы его взял сканер с экрана Telegram.
MIN_QR_PX = 640
FOOTER_PX = 56


def vpn_payload_bytes(vpn_link: str) -> bytes:
    """Сжатые байты qCompress из ссылки vpn://..."""
    s = vpn_link.strip()
    if s.startswith("vpn://"):
        s = s[6:]
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s + pad)


def vpn_from_payload(payload: bytes) -> str:
    b64 = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
    return "vpn://" + b64


def _chunk_count(size: int) -> int:
    if size <= 0:
        return 1
    return int(math.ceil(size / float(QR_CHUNK_SIZE)))


def pack_chunk(total: int, chunk_id: int, data: bytes) -> str:
    """Один кадр: QDataStream (BigEndian) + base64url без паддинга."""
    if not (1 <= total <= 255 and 0 <= chunk_id < total):
        raise ValueError("некорректный номер чанка: %s/%s" % (chunk_id, total))
    # qint16, quint8, quint8, QByteArray (quint32 length + bytes)
    raw = struct.pack(">hBBI", QR_MAGIC, total, chunk_id, len(data)) + data
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def unpack_chunk(text: str) -> tuple[int, int, bytes]:
    """Разобрать один отсканированный кадр. Возвращает (total, id, data)."""
    s = text.strip()
    pad = "=" * ((4 - len(s) % 4) % 4)
    raw = base64.urlsafe_b64decode(s + pad)
    if len(raw) < 8:
        raise ValueError("слишком короткий кадр QR")
    magic, total, chunk_id, length = struct.unpack(">hBBI", raw[:8])
    if magic != QR_MAGIC:
        raise ValueError("не magic Amnezia QR: %s" % magic)
    data = raw[8:8 + length]
    if len(data) != length:
        raise ValueError("обрезанный чанк %s" % chunk_id)
    return total, chunk_id, data


def split_payload(payload: bytes) -> list[str]:
    """Нарезать сжатый конфиг на тексты QR в официальном формате."""
    total = _chunk_count(len(payload))
    out = []
    for i in range(total):
        piece = payload[i * QR_CHUNK_SIZE:(i + 1) * QR_CHUNK_SIZE]
        out.append(pack_chunk(total, i, piece))
    return out


def split_vpn_link(vpn_link: str) -> list[str]:
    return split_payload(vpn_payload_bytes(vpn_link))


def assemble_chunks(texts: list[str]) -> bytes:
    """Алгоритм parseQrCodeChunk: сложить чанки по id, когда собраны все."""
    got: dict[int, bytes] = {}
    total_seen: int | None = None
    for text in texts:
        total, chunk_id, data = unpack_chunk(text)
        if total_seen is not None and total_seen != total:
            # как в клиенте: смена total сбрасывает набор
            got.clear()
        total_seen = total
        got[chunk_id] = data
    if total_seen is None:
        raise ValueError("нет ни одного чанка Amnezia QR")
    missing = [i for i in range(total_seen) if i not in got]
    if missing:
        raise ValueError("не хватает чанков: %s" % missing)
    return b"".join(got[i] for i in range(total_seen))


def assemble_vpn_link(texts: list[str]) -> str:
    return vpn_from_payload(assemble_chunks(texts))


def qr_version_for(text: str) -> int:
    """Минимальная версия QR (ECC L), в которую влезает текст кадра."""
    import qrcode
    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_L)
    qr.add_data(text)
    return int(qr.best_fit())


def shared_qr_version(texts: list[str]) -> int:
    """Общая версия для всей серии: по самому плотному (длинному) чанку."""
    if not texts:
        return 1
    return max(qr_version_for(t) for t in texts)


def _qr_image(text: str, box_size: int = 8, border: int = 4, version: int | None = None):
    import qrcode
    qr = qrcode.QRCode(
        version=version,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=box_size,
        border=border,
    )
    qr.add_data(text)
    # fit=False при заданной версии: короткий хвост не сжимается в QR меньшего размера.
    qr.make(fit=version is None)
    return qr.make_image(fill_color="black", back_color="white").convert("RGB")


def _with_footer(img, label: str):
    from PIL import Image, ImageDraw, ImageFont
    w, h = img.size
    scale = max(1, (MIN_QR_PX + 40) // max(w, 1))
    if w * scale < MIN_QR_PX:
        scale = int(math.ceil(MIN_QR_PX / float(w)))
    if scale > 1:
        img = img.resize((w * scale, h * scale), Image.Resampling.NEAREST)
        w, h = img.size
    footer = FOOTER_PX
    canvas = Image.new("RGB", (w, h + footer), "white")
    canvas.paste(img, (0, 0))
    draw = ImageDraw.Draw(canvas)
    try:
        font = ImageFont.load_default()
    except Exception:
        font = None
    # текст под QR, вне тихой зоны самого кода
    tw = draw.textlength(label, font=font) if hasattr(draw, "textlength") else len(label) * 6
    x = max(8, (w - int(tw)) // 2)
    draw.text((x, h + (footer - 12) // 2), label, fill="black", font=font)
    return canvas


def render_frame(text: str, index: int, total: int, version: int | None = None):
    """Один кадр серии: QR + подпись «кадр i / n».

    *version* — общая для всей серии (максимум по чанкам), чтобы все кадры
    имели одинаковое число модулей и одинаковый размер картинки.
    """
    img = _qr_image(text, version=version)
    label = "кадр %d / %d  ·  AmneziaVPN" % (index + 1, total)
    return _with_footer(img, label)


def render_series(texts: list[str]):
    """Все кадры серии одного размера: общая версия QR = max по чанкам."""
    version = shared_qr_version(texts)
    frames = [render_frame(t, i, len(texts), version=version) for i, t in enumerate(texts)]
    return version, frames


def build_gif(vpn_link: str, duration_ms: int = FRAME_DURATION_MS) -> bytes:
    """Анимированный GIF: по секунде на кадр, бесконечный цикл."""
    texts = split_vpn_link(vpn_link)
    _, frames = render_series(texts)
    buf = io.BytesIO()
    frames[0].save(
        buf,
        format="GIF",
        save_all=True,
        append_images=frames[1:],
        duration=duration_ms,
        loop=0,
        optimize=False,
        disposal=2,
    )
    buf.seek(0)
    return buf.getvalue()


def iter_gif_frames(gif_bytes: bytes):
    from PIL import Image
    img = Image.open(io.BytesIO(gif_bytes))
    n = getattr(img, "n_frames", 1)
    for i in range(n):
        img.seek(i)
        yield img.copy().convert("RGB")


def write_mp4(frames, path: str, fps: int = 1) -> None:
    """Необязательный MP4 (Telegram лучше играет animation/mp4, чем GIF)."""
    import os, subprocess, tempfile
    from PIL import Image
    frames = list(frames)
    if not frames:
        raise ValueError("нет кадров")
    # h264 хочет чётные стороны
    w, h = frames[0].size
    w -= w % 2
    h -= h % 2
    tmp = tempfile.mkdtemp(prefix="awg-qr-frames-")
    try:
        for i, fr in enumerate(frames):
            if fr.size != (w, h):
                fr = fr.crop((0, 0, w, h))
            fr.save(os.path.join(tmp, "f%03d.png" % i))
        cmd = [
            "ffmpeg", "-y", "-loglevel", "error",
            "-framerate", str(fps),
            "-i", os.path.join(tmp, "f%03d.png"),
            "-c:v", "libx264", "-pix_fmt", "yuv420p",
            "-movflags", "+faststart",
            path,
        ]
        subprocess.check_call(cmd)
    finally:
        for name in os.listdir(tmp):
            os.remove(os.path.join(tmp, name))
        os.rmdir(tmp)


@dataclass
class QrPreview:
    vpn_link: str
    texts: list[str]
    gif: bytes
    n_frames: int


def preview_from_vpn(vpn_link: str) -> QrPreview:
    texts = split_vpn_link(vpn_link)
    return QrPreview(
        vpn_link=vpn_link,
        texts=texts,
        gif=build_gif(vpn_link),
        n_frames=len(texts),
    )
