# -*- coding: utf-8 -*-
"""Подгрузка libzbar для pyzbar в тестах (библиотека может лежать в .venv/lib)."""
from __future__ import annotations

import ctypes
import ctypes.util
import os
from pathlib import Path


def _libdir() -> Path:
    # tests/ -> app/ -> repo/.venv/lib
    repo = Path(__file__).resolve().parents[2]
    return repo / ".venv" / "lib"


def load_pyzbar_decode():
    libdir = _libdir()
    if libdir.is_dir():
        os.environ["LD_LIBRARY_PATH"] = str(libdir) + os.pathsep + os.environ.get("LD_LIBRARY_PATH", "")
        for name in ("libv4lconvert.so.0", "libv4l2.so.0", "libzbar.so.0"):
            path = libdir / name
            if path.exists():
                try:
                    ctypes.CDLL(str(path), mode=ctypes.RTLD_GLOBAL)
                except OSError:
                    pass
        orig = ctypes.util.find_library

        def find_library(name):
            if name == "zbar":
                cand = libdir / "libzbar.so.0"
                if cand.exists():
                    return str(cand)
            return orig(name)

        ctypes.util.find_library = find_library
    from pyzbar.pyzbar import decode
    return decode
