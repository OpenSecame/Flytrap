"""Per-persona web UI: hand-built lookalike pages and static files, served at each product's real paths.

Each persona has a folder here (exchange/, fortigate/, ...). Templates use {{name}} placeholders filled at
request time; static files are served as they are. Everything is written for Flytrap: no vendor files,
logos or scripts are copied. Logos are simple original SVG shapes.
"""
from __future__ import annotations

import html
import os
import re
import struct
import zlib
from functools import lru_cache

HERE = os.path.dirname(os.path.abspath(__file__))
TYPES = {".html": "text/html; charset=utf-8", ".css": "text/css", ".js": "application/javascript",
         ".svg": "image/svg+xml", ".ico": "image/x-icon", ".png": "image/png", ".json": "application/json",
         ".xml": "text/xml; charset=utf-8", ".txt": "text/plain; charset=utf-8", ".gif": "image/gif"}
_VAR = re.compile(r"\{\{(\w+)\}\}")


@lru_cache(maxsize=256)
def _read(persona: str, name: str) -> bytes | None:
    if not re.fullmatch(r"[a-z0-9-]+", persona) or not re.fullmatch(r"[A-Za-z0-9_.-]+", name) or ".." in name:
        return None
    path = os.path.join(HERE, persona, name)
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except OSError:
        return None


def content_type(name: str) -> str:
    return TYPES.get(os.path.splitext(name)[1].lower(), "application/octet-stream")


def static(persona: str, name: str):
    """(headers, bytes) for a static file of a persona, or None."""
    data = _read(persona, name)
    if data is None:
        return None
    return {"Content-Type": content_type(name)}, data


@lru_cache(maxsize=64)
def _routes(persona: str) -> dict:
    """static.txt in a persona folder: one `<url path> <file>` per line; # comments. Paths match without case."""
    data = _read(persona, "static.txt")
    out = {}
    for line in (data or b"").decode("utf-8").splitlines():
        parts = line.split("#", 1)[0].split()
        if len(parts) == 2:
            out[parts[0].lower()] = parts[1]
    return out


def serve(persona: str, path: str):
    """(headers, bytes) when this persona has a static file at this URL path, else None."""
    name = _routes(persona).get(path.lower())
    if name and name.startswith("@favicon:"):          # @favicon:<ring|bar|grid>:<fg hex>:<bg hex>
        _, kind, fg, bg = name.split(":")
        return {"Content-Type": "image/x-icon"}, favicon(kind, _rgb(fg), _rgb(bg))
    return static(persona, name) if name else None


def _rgb(h: str) -> tuple:
    return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))


def render(persona: str, name: str, **values) -> str:
    """Fill {{name}} placeholders. Values are HTML-escaped unless the key ends in _html."""
    data = _read(persona, name)
    if data is None:
        raise FileNotFoundError(f"{persona}/{name}")

    def sub(m):
        key = m.group(1)
        val = values.get(key, "")
        return str(val) if key.endswith("_html") else html.escape(str(val), quote=True)
    return _VAR.sub(sub, data.decode("utf-8"))


# ------------------------------------------------------------------ favicons, drawn rather than copied

def _png(size: int, pixel) -> bytes:
    rows = b"".join(b"\x00" + b"".join(bytes(pixel(x, y, size)) for x in range(size)) for y in range(size))

    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xffffffff)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows, 9)) + chunk(b"IEND", b""))


def _shape(kind: str, fg, bg):
    def pixel(x, y, n):
        cx = cy = (n - 1) / 2
        u, v = (x - cx) / (n / 2), (y - cy) / (n / 2)          # -1..1
        inside = max(abs(u), abs(v)) <= 0.94 and not (abs(u) > 0.8 and abs(v) > 0.8 and (abs(u) - .8) ** 2 + (abs(v) - .8) ** 2 > .02)
        if not inside:
            return (0, 0, 0, 0)
        r = (u * u + v * v) ** .5
        if kind == "ring" and 0.36 <= r <= 0.62:
            return (*fg, 255)
        if kind == "bar" and abs(v) <= 0.16 and abs(u) <= 0.62:
            return (*fg, 255)
        if kind == "grid" and (abs(u) <= 0.62 and abs(v) <= 0.62) and (int((u + 1) * 3) + int((v + 1) * 3)) % 2 == 0:
            return (*fg, 255)
        return (*bg, 255)
    return pixel


@lru_cache(maxsize=32)
def favicon(kind: str, fg: tuple, bg: tuple) -> bytes:
    """A 16+32 px .ico (PNG-compressed entries): a rounded square in bg with a simple fg mark."""
    imgs = [_png(n, _shape(kind, fg, bg)) for n in (16, 32)]
    head = struct.pack("<HHH", 0, 1, len(imgs))
    off = 6 + 16 * len(imgs)
    entries = b""
    for n, data in zip((16, 32), imgs):
        entries += struct.pack("<BBBBHHII", n, n, 0, 0, 1, 32, len(data), off)
        off += len(data)
    return head + entries + b"".join(imgs)
