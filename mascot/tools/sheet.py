#!/usr/bin/env python3
"""Contact sheet for pixel-art grids (stdlib only).

Usage: sheet.py out.png grid1.json [grid2.json ...]

One column per grid. Rows: 1x, 2x and 4x on white; the same on GitHub dark (#0d1117); then a solid silhouette at 4x.
Each grid sits at the top-left of its cell; every cell is sized for the largest grid. Below the sheet nothing is
labelled: the columns follow the argument order.
Adapted from agentbox mascot/tools/sheet.py (github.com/dbabi/agentbox, Apache-2.0, same owner).
"""
import json, struct, sys, zlib


def load(path):
    g = json.load(open(path))
    rows = g["rows"] if "rows" in g else g["frames"][0]
    pal = {k: (None if v == "transparent" else tuple(int(v.lstrip("#")[i:i + 2], 16) for i in (0, 2, 4)))
           for k, v in g["palette"].items()}
    w = len(rows[0])
    for i, r in enumerate(rows):
        if len(r) != w:
            sys.exit(f"{path}: row {i} has width {len(r)}, want {w}")
        for c in r:
            if c not in pal:
                sys.exit(f"{path}: row {i}: char {c!r} not in palette")
    return pal, rows


def write_png(path, w, h, px):
    raw = b"".join(b"\x00" + bytes(c for p in px[y * w:(y + 1) * w] for c in p) for y in range(h))
    ck = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    open(path, "wb").write(b"\x89PNG\r\n\x1a\n" + ck(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
                           + ck(b"IDAT", zlib.compress(raw, 9)) + ck(b"IEND", b""))


def blit(px, W, pal, rows, x0, y0, s, solid=None):
    for y, r in enumerate(rows):
        for x, c in enumerate(r):
            col = pal[c]
            if col is None:
                continue
            if solid is not None:
                col = solid
            for dy in range(s):
                for dx in range(s):
                    px[(y0 + y * s + dy) * W + x0 + x * s + dx] = col


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    out, grids = sys.argv[1], [load(p) for p in sys.argv[2:]]
    gw = max(len(r[0]) for _, r in grids)
    gh = max(len(r) for _, r in grids)
    gap = 8
    cell_w = gw * 7 + gap * 2 + 16  # 1x, 2x and 4x side by side
    bands = [((255, 255, 255), None), ((13, 17, 23), None), ((255, 255, 255), (0, 0, 0))]
    band_h = gh * 4 + 16
    W, H = cell_w * len(grids), band_h * len(bands)
    px = [(255, 255, 255)] * (W * H)
    for b, (bg, solid) in enumerate(bands):
        for y in range(b * band_h, (b + 1) * band_h):
            for x in range(W):
                px[y * W + x] = bg
        for i, (pal, rows) in enumerate(grids):
            x0, y0 = i * cell_w + 8, b * band_h + 8
            if solid is not None:  # the silhouette at 4x, where the colour band shows the 4x render
                blit(px, W, pal, rows, x0 + gw * 3 + gap * 2, y0, 4, solid)
                continue
            blit(px, W, pal, rows, x0, y0, 1)
            blit(px, W, pal, rows, x0 + gw + gap, y0, 2)
            blit(px, W, pal, rows, x0 + gw * 3 + gap * 2, y0, 4)
    write_png(out, W, H, px)


if __name__ == "__main__":
    main()
