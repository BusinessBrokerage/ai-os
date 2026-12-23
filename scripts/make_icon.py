#!/usr/bin/env python3
"""Generates a crisp multi-size Windows .ico icon for AI-OS Forge (pure Python stdlib, 0 GPU)."""

from __future__ import annotations

import math
import pathlib
import struct
import zlib


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def _clamp01(v: float) -> float:
    return 0.0 if v < 0.0 else (1.0 if v > 1.0 else v)


def _smoothstep(edge0: float, edge1: float, x: float) -> float:
    t = _clamp01((x - edge0) / (edge1 - edge0))
    return t * t * (3.0 - 2.0 * t)


def _render_rgba_png(size: int) -> bytes:
    raw = bytearray()
    half = (size - 1) * 0.5
    inv_half = 1.0 / max(1.0, half)
    # 2x2 anti-aliasing scale normalized to [-1, 1]
    aa = 0.025

    for y in range(size):
        raw.append(0)  # filter type 0 (None)
        ny = (y - half) * inv_half
        for x in range(size):
            nx = (x - half) * inv_half

            # Rounded squircle mask
            ax = abs(nx) - 0.62
            ay = abs(ny) - 0.62
            qx = max(ax, 0.0)
            qy = max(ay, 0.0)
            sdf_box = math.hypot(qx, qy) + min(max(ax, ay), 0.0) - 0.28
            alpha_box = 1.0 - _smoothstep(-aa, aa, sdf_box)

            if alpha_box <= 0.001:
                raw.extend((0, 0, 0, 0))
                continue

            # Obsidian gradient background
            bg_grad = _clamp01((ny + 1.0) * 0.5)
            r = 11.0 + 9.0 * (1.0 - bg_grad)
            g = 17.0 + 13.0 * (1.0 - bg_grad)
            b = 27.0 + 18.0 * (1.0 - bg_grad)

            # Subtle inner border highlight
            border = math.exp(-((sdf_box + 0.03) / 0.035) ** 2)
            r += 24.0 * border
            g += 195.0 * border * 0.45
            b += 165.0 * border * 0.45

            # Radial System Orb glow
            dist = math.hypot(nx, ny)
            glow = math.exp(-(dist / 0.55) ** 2)
            r += 16.0 * glow
            g += 170.0 * glow * 0.42
            b += 185.0 * glow * 0.42

            # Outer orbital ring
            ring1 = math.exp(-((dist - 0.52) / 0.055) ** 2)
            angle = math.atan2(ny, nx)
            sweep = 0.55 + 0.45 * math.cos(angle + 0.8)
            r += (32.0 * (1.0 - sweep) + 52.0 * sweep) * ring1
            g += (220.0 * (1.0 - sweep) + 195.0 * sweep) * ring1
            b += (165.0 * (1.0 - sweep) + 250.0 * sweep) * ring1

            # Inner core orb
            orb = 1.0 - _smoothstep(0.24 - aa, 0.24 + aa, dist)
            core_hi = math.exp(-(math.hypot(nx + 0.08, ny + 0.09) / 0.16) ** 2)
            if orb > 0.0:
                or_ = 20.0 + 190.0 * core_hi
                og_ = 215.0 + 40.0 * core_hi
                ob_ = 195.0 + 60.0 * core_hi
                r = r * (1.0 - orb) + or_ * orb
                g = g * (1.0 - orb) + og_ * orb
                b = b * (1.0 - orb) + ob_ * orb

            # Crisp 3-node constellation dots on outer ring
            for ang in (-0.85, 1.25, 3.35):
                dx = nx - 0.52 * math.cos(ang)
                dy = ny - 0.52 * math.sin(ang)
                nd = math.hypot(dx, dy)
                dot = 1.0 - _smoothstep(0.065 - aa, 0.065 + aa, nd)
                if dot > 0.0:
                    r = r * (1.0 - dot) + 225.0 * dot
                    g = g * (1.0 - dot) + 255.0 * dot
                    b = b * (1.0 - dot) + 245.0 * dot

            raw.append(int(min(255.0, max(0.0, r))))
            raw.append(int(min(255.0, max(0.0, g))))
            raw.append(int(min(255.0, max(0.0, b))))
            raw.append(int(min(255.0, max(0.0, alpha_box * 255.0))))

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=9)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )


def write_ico(out_path: pathlib.Path, sizes: tuple[int, ...] = (256, 64)) -> None:
    frames = [(s, _render_rgba_png(s)) for s in sizes]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    header = struct.pack("<HHH", 0, 1, len(frames))
    offset = 6 + 16 * len(frames)
    entries = bytearray()
    payload = bytearray()
    for size, png in frames:
        dim = 0 if size >= 256 else size
        entries.extend(struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(png), offset))
        payload.extend(png)
        offset += len(png)
    out_path.write_bytes(header + bytes(entries) + bytes(payload))


def main() -> int:
    repo_root = pathlib.Path(__file__).resolve().parents[1]
    out = repo_root / "assets" / "ai-os.ico"
    write_ico(out, (256, 64))
    print(f"wrote {out} ({out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
