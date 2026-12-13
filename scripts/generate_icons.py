"""Generate ForgeAgent desktop application icons (PNG + Windows ICO) using only Python stdlib."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
ICONS_DIR = REPO_ROOT / "desktop" / "src-tauri" / "icons"

# Brand orange (#c96442) rounded-square with crisp white lightning bolt
BG_RGBA = (0xC9, 0x64, 0x42, 0xFF)
FG_RGBA = (0xFF, 0xFF, 0xFF, 0xFF)
TRANSPARENT = (0x00, 0x00, 0x00, 0x00)

# Lightning bolt polygon in normalized 32x32 coordinates matching server.py favicon
_BOLT_POLY = [
    (17.5, 4.5),
    (7.5, 18.0),
    (15.2, 18.0),
    (14.0, 27.5),
    (24.5, 14.0),
    (16.8, 14.0),
]


def _point_in_poly(x: float, y: float, poly: list[tuple[float, float]]) -> bool:
    inside = False
    n = len(poly)
    j = n - 1
    for i in range(n):
        xi, yi = poly[i]
        xj, yj = poly[j]
        if ((yi > y) != (yj > y)) and (x < (xj - xi) * (y - yi) / (yj - yi + 1e-12) + xi):
            inside = not inside
        j = i
    return inside


def _in_rounded_rect(x: float, y: float, radius: float = 7.2) -> bool:
    margin = 1.0
    lo = margin
    hi = 32.0 - margin
    if x < lo or x > hi or y < lo or y > hi:
        return False
    cx = min(max(x, lo + radius), hi - radius)
    cy = min(max(y, lo + radius), hi - radius)
    dx = x - cx
    dy = y - cy
    return (dx * dx + dy * dy) <= radius * radius


def _render_rgba(size: int) -> bytes:
    """Render supersampled 2x2 anti-aliased RGBA pixels."""
    out = bytearray(size * size * 4)
    offsets = (0.25, 0.75)
    idx = 0
    scale = 32.0 / size
    for py in range(size):
        for px in range(size):
            r = g = b = a = 0
            for oy in offsets:
                sy = (py + oy) * scale
                for ox in offsets:
                    sx = (px + ox) * scale
                    if _in_rounded_rect(sx, sy):
                        col = FG_RGBA if _point_in_poly(sx, sy, _BOLT_POLY) else BG_RGBA
                    else:
                        col = TRANSPARENT
                    r += col[0]
                    g += col[1]
                    b += col[2]
                    a += col[3]
            out[idx] = r // 4
            out[idx + 1] = g // 4
            out[idx + 2] = b // 4
            out[idx + 3] = a // 4
            idx += 4
    return bytes(out)


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def encode_png(size: int, rgba: bytes) -> bytes:
    stride = size * 4
    raw = bytearray()
    for row in range(size):
        raw.append(0)  # filter type 0 (None)
        start = row * stride
        raw.extend(rgba[start : start + stride])
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=9)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )


def encode_ico(png_frames: list[tuple[int, bytes]]) -> bytes:
    """Pack PNG-compressed frames into a valid multi-resolution Windows ICO container."""
    count = len(png_frames)
    header = struct.pack("<HHH", 0, 1, count)
    offset = 6 + count * 16
    entries = bytearray()
    blobs = bytearray()
    for size, png_data in png_frames:
        dim = 0 if size >= 256 else size
        entries.extend(
            struct.pack(
                "<BBBBHHII",
                dim,
                dim,
                0,
                0,
                1,
                32,
                len(png_data),
                offset,
            )
        )
        blobs.extend(png_data)
        offset += len(png_data)
    return header + bytes(entries) + bytes(blobs)


def generate_all() -> None:
    ICONS_DIR.mkdir(parents=True, exist_ok=True)
    cache: dict[int, bytes] = {}
    for size in (32, 48, 128, 256):
        cache[size] = encode_png(size, _render_rgba(size))

    (ICONS_DIR / "32x32.png").write_bytes(cache[32])
    (ICONS_DIR / "128x128.png").write_bytes(cache[128])
    (ICONS_DIR / "128x128@2x.png").write_bytes(cache[256])
    (ICONS_DIR / "icon.png").write_bytes(cache[256])

    ico_bytes = encode_ico([(32, cache[32]), (48, cache[48]), (256, cache[256])])
    (ICONS_DIR / "icon.ico").write_bytes(ico_bytes)
    print(f"Generated Tauri icons in {ICONS_DIR}")


if __name__ == "__main__":
    generate_all()
