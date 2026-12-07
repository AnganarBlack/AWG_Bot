# -*- coding: utf-8 -*-
"""Формат мульти-QR AmneziaVPN: нарезка, сборка, декод каждого кадра GIF."""
from __future__ import annotations

import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import awgctl
import fixtures
import amnezia_qr

# build_vpn_link читает живой conf — в юнит-тестах его подменяет фикстура.
awgctl.read_file = fixtures.fake_read_file()


def dummy_vpn_link(description: str = "Dummy test client") -> str:
    """vpn:// как у бота, но с выдуманным ключом из фикстур — не боевой."""
    return awgctl.build_vpn_link(
        awgctl.TUNNELS["awg2"],
        fixtures.CLIENT_PRIV, fixtures.CLIENT_PUB, "10.8.1.77",
        fixtures.SRV_PUB_KEY, fixtures.SRV_PSK_KEY, description,
    )


def padded_vpn_link(min_payload: int) -> str:
    """Достаточно длинное описание, чтобы сжатый payload занял несколько чанков."""
    # сжатие хорошо работает на повторах, поэтому мешаем «шум»
    pad = "".join("x%02x" % (i % 256) for i in range(max(4000, min_payload * 3)))
    return dummy_vpn_link("Dummy padded " + pad)


class TestChunkFormat(unittest.TestCase):

    def test_header_is_qdatastream_be(self):
        data = b"abc"
        text = amnezia_qr.pack_chunk(2, 1, data)
        import base64
        raw = base64.urlsafe_b64decode(text + "=")
        magic, total, cid, length = struct.unpack(">hBBI", raw[:8])
        self.assertEqual(magic, 1984)
        self.assertEqual((total, cid, length), (2, 1, 3))
        self.assertEqual(raw[8:], data)

    def test_pack_unpack_roundtrip(self):
        text = amnezia_qr.pack_chunk(3, 0, b"hello" * 20)
        total, cid, data = amnezia_qr.unpack_chunk(text)
        self.assertEqual((total, cid, data), (3, 0, b"hello" * 20))

    def test_reject_wrong_magic(self):
        raw = struct.pack(">hBBI", 1999, 1, 0, 1) + b"x"
        import base64
        text = base64.urlsafe_b64encode(raw).decode().rstrip("=")
        with self.assertRaises(ValueError):
            amnezia_qr.unpack_chunk(text)

    def test_chunk_size_matches_upstream(self):
        self.assertEqual(amnezia_qr.QR_CHUNK_SIZE, 850)
        self.assertEqual(amnezia_qr.QR_MAGIC, 1984)

    def test_split_emptyish_payload_one_chunk(self):
        texts = amnezia_qr.split_payload(b"short")
        self.assertEqual(len(texts), 1)
        self.assertEqual(amnezia_qr.assemble_chunks(texts), b"short")

    def test_split_spans_two_chunks(self):
        payload = os.urandom(851)
        texts = amnezia_qr.split_payload(payload)
        self.assertEqual(len(texts), 2)
        _, id0, d0 = amnezia_qr.unpack_chunk(texts[0])
        _, id1, d1 = amnezia_qr.unpack_chunk(texts[1])
        self.assertEqual((id0, id1), (0, 1))
        self.assertEqual(len(d0), 850)
        self.assertEqual(len(d1), 1)
        self.assertEqual(amnezia_qr.assemble_chunks(texts), payload)

    def test_assemble_out_of_order(self):
        payload = os.urandom(1700)
        texts = amnezia_qr.split_payload(payload)
        self.assertEqual(amnezia_qr.assemble_chunks(list(reversed(texts))), payload)

    def test_assemble_missing_chunk_raises(self):
        texts = amnezia_qr.split_payload(os.urandom(1700))
        with self.assertRaises(ValueError):
            amnezia_qr.assemble_chunks(texts[:1])


class TestVpnRoundtrip(unittest.TestCase):

    def test_bot_like_vpn_link_roundtrip(self):
        link = dummy_vpn_link()
        self.assertTrue(link.startswith("vpn://"))
        self.assertEqual(fixtures.CLIENT_PRIV, "CLIENTPRIVATEKEYAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        assembled = amnezia_qr.assemble_vpn_link(amnezia_qr.split_vpn_link(link))
        self.assertEqual(assembled, link)

    def test_multichunk_vpn_link_roundtrip(self):
        link = padded_vpn_link(amnezia_qr.QR_CHUNK_SIZE + 10)
        texts = amnezia_qr.split_vpn_link(link)
        self.assertGreaterEqual(len(texts), 2)
        self.assertEqual(amnezia_qr.assemble_vpn_link(texts), link)


class TestGifScan(unittest.TestCase):
    """Декод каждого кадра GIF через pyzbar и сборка той же процедурой, что у клиента."""

    @classmethod
    def setUpClass(cls):
        from zbarutil import load_pyzbar_decode
        # не атрибут инстанса: pyzbar.decode(image), иначе self уезжает первым аргументом
        cls.zbar_decode = staticmethod(load_pyzbar_decode())

    def _scan_gif(self, gif: bytes) -> list[str]:
        texts = []
        for frame in amnezia_qr.iter_gif_frames(gif):
            found = self.zbar_decode(frame)
            self.assertTrue(found, "кадр GIF не прочитался pyzbar/zbar")
            # берём самый длинный QR на кадре (подпись в футере — не QR)
            payload = max((f.data for f in found), key=len)
            texts.append(payload.decode("utf-8"))
        return texts

    def test_gif_frames_reassemble_to_original_vpn(self):
        link = padded_vpn_link(amnezia_qr.QR_CHUNK_SIZE + 50)
        prev = amnezia_qr.preview_from_vpn(link)
        self.assertGreaterEqual(prev.n_frames, 2)
        scanned = self._scan_gif(prev.gif)
        self.assertEqual(len(scanned), prev.n_frames)
        self.assertEqual(amnezia_qr.assemble_vpn_link(scanned), link)

    def test_realistic_dummy_gif_roundtrips(self):
        """Боевой по форме vpn:// (фикстурные ключи) тоже собирается из кадров GIF."""
        link = dummy_vpn_link("short dummy")
        gif = amnezia_qr.build_gif(link)
        scanned = self._scan_gif(gif)
        self.assertGreaterEqual(len(scanned), 1)
        self.assertEqual(amnezia_qr.assemble_vpn_link(scanned), link)

    def test_all_frames_same_size_and_qr_version(self):
        """Короткий хвост не даёт меньший QR: все кадры одной версии и размера."""
        import qrcode
        # и типичная ссылка (хвост короче 850), и искусственно растянутая
        links = [
            dummy_vpn_link("short dummy"),
            padded_vpn_link(amnezia_qr.QR_CHUNK_SIZE + 50),
        ]
        for link in links:
            texts = amnezia_qr.split_vpn_link(link)
            self.assertGreaterEqual(len(texts), 2, msg="ожидали несколько чанков")
            self.assertLess(
                len(texts[-1]), len(texts[0]),
                msg="последний чанк должен быть короче первого, иначе тест не про форму",
            )
            needed = [amnezia_qr.qr_version_for(t) for t in texts]
            shared = amnezia_qr.shared_qr_version(texts)
            self.assertEqual(shared, max(needed))
            self.assertGreater(shared, needed[-1])

            version, frames = amnezia_qr.render_series(texts)
            self.assertEqual(version, shared)
            sizes = {fr.size for fr in frames}
            self.assertEqual(len(sizes), 1, msg="разные размеры кадров: %s" % (sizes,))

            # одинаковое число модулей (не только холст GIF)
            module_counts = []
            pixel_sizes = []
            for t in texts:
                qr = qrcode.QRCode(
                    version=shared,
                    error_correction=qrcode.constants.ERROR_CORRECT_L,
                    box_size=8,
                    border=4,
                )
                qr.add_data(t)
                qr.make(fit=False)
                module_counts.append(qr.modules_count)
                pixel_sizes.append(qr.make_image().size)
            self.assertEqual(len(set(module_counts)), 1)
            self.assertEqual(len(set(pixel_sizes)), 1)
            self.assertEqual(module_counts[0], 17 + 4 * shared)

            gif = amnezia_qr.build_gif(link)
            gif_sizes = [fr.size for fr in amnezia_qr.iter_gif_frames(gif)]
            self.assertEqual(len(set(gif_sizes)), 1)
            self.assertEqual(gif_sizes[0], frames[0].size)
            # после правки короткие кадры больше не сидят пятном в углу холста
            from PIL import Image, ImageChops
            boxes = []
            footer = amnezia_qr.FOOTER_PX
            for fr in frames:
                w, h = fr.size
                body = fr.crop((0, 0, w, h - footer))
                box = ImageChops.difference(body, Image.new("RGB", body.size, "white")).getbbox()
                boxes.append(box)
            self.assertTrue(all(b == boxes[0] for b in boxes), msg="разный bounding box QR: %s" % (boxes,))

    def test_frame_duration_is_one_second(self):
        from PIL import Image
        import io
        link = padded_vpn_link(amnezia_qr.QR_CHUNK_SIZE + 10)
        gif = amnezia_qr.build_gif(link)
        img = Image.open(io.BytesIO(gif))
        # Pillow хранит duration в info кадра
        durations = []
        for i in range(getattr(img, "n_frames", 1)):
            img.seek(i)
            durations.append(img.info.get("duration", amnezia_qr.FRAME_DURATION_MS))
        self.assertTrue(durations)
        self.assertTrue(all(d == amnezia_qr.FRAME_DURATION_MS for d in durations))


if __name__ == "__main__":
    unittest.main(verbosity=2)
