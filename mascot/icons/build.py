"""Icon set for the agent-gateway mascot (Yett), from the master grids. Stdlib only.
Run from mascot/: python3 -I icons/build.py   (it finds every file from its own location, so the working folder does not matter)
It renders with tools/px.py, checks every output pixel-exactly against the grids, and stops with an AssertionError on a mismatch.

Outputs (icons/): favicon-16 (16 grid x1), favicon-32 (32 grid x1), icon-64/128/256 (32 grid x2/x4/x8),
avatar-460 (32 grid x12 on solid Blush, as centred as it can be while GitHub's circle crop keeps all of the art),
preview-icons.png and preview-avatar.png (review images).
Outputs (mascot/): agent-gateway-mascot.png (32 grid x16 = 512 px) and agent-gateway-mascot.svg."""
# Adapted from agentbox mascot/icons/build.py (github.com/dbabi/agentbox, Apache-2.0, same owner).
import importlib.util, json, math, os, struct, sys, zlib
import xml.etree.ElementTree as ET

sys.dont_write_bytecode = True  # loading tools/px.py below must not leave a __pycache__ in the repo
if not __debug__: sys.exit("run without -O: the pixel checks are asserts")

M = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # the mascot/ dir
OUT = f"{M}/icons"
G16, G32 = f"{M}/master/grid16.json", f"{M}/master/grid32.json"
AV_N, AV_S, AV_BG = 460, 12, "p"  # avatar size, integer scale, palette key of the solid background (Blush)

_spec = importlib.util.spec_from_file_location("px", f"{M}/tools/px.py")
PX = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(PX)  # px.py's own encoder, so the files match `python3 -I tools/px.py`


def read_png(path):  # reads the PNGs px.py and this script write: 8-bit RGBA or RGB, filter 0 on every row
    d = open(path, "rb").read()
    w, h, depth, ctype = struct.unpack(">IIBB", d[16:26])
    n = {6: 4, 2: 3}[ctype]
    assert depth == 8, path
    idat, i = b"", 8
    while i < len(d):
        k = struct.unpack(">I", d[i:i + 4])[0]
        if d[i + 4:i + 8] == b"IDAT": idat += d[i + 8:i + 8 + k]
        i += 12 + k
    raw, st = zlib.decompress(idat), n * w + 1
    assert all(raw[y * st] == 0 for y in range(h)), path
    return w, h, [tuple(raw[y * st + 1 + n * x:y * st + 1 + n * x + n]) for y in range(h) for x in range(w)]


def rgba(v): return (0, 0, 0, 0) if v == "transparent" else tuple(int(v[i:i + 2], 16) for i in (1, 3, 5)) + (255,)


def check(path, grid, scale, ox=0, oy=0, size=None, bg=None):
    """Every output pixel must equal the grid cell it maps to (integer scale, integer offset), or the background."""
    pal, rows = grid["palette"], grid["rows"]
    w, h, p = read_png(path)
    size = size or len(rows[0]) * scale
    assert (w, h) == (size, size), (path, w, h)
    for y in range(h):
        for x in range(w):
            gx, gy = (x - ox) // scale, (y - oy) // scale
            inside = x >= ox and y >= oy and gx < len(rows[0]) and gy < len(rows)
            want = rgba(pal[rows[gy][gx]]) if inside else (0, 0, 0, 0)
            if bg and want[3] == 0: want = rgba(pal[bg])
            assert p[y * w + x] == want, (path, x, y, p[y * w + x], want)
    return w, h, p


def check_svg(path, rows):
    """Paint the SVG's rects on an empty grid: they must cover exactly the grid's coloured cells, once each, in its colours."""
    root, ns = ET.parse(path).getroot(), "{http://www.w3.org/2000/svg}"
    n = len(rows)
    assert (root.tag, root.get("viewBox"), root.get("shape-rendering")) == (ns + "svg", f"0 0 {n} {n}", "crispEdges"), path
    got = [[None] * n for _ in range(n)]
    for r in root:
        assert r.tag == ns + "rect", (path, r.tag)
        x, y, w, h = (int(r.get(k)) for k in ("x", "y", "width", "height"))
        for yy in range(y, y + h):
            for xx in range(x, x + w):
                assert got[yy][xx] is None, (path, "overlap", xx, yy)
                got[yy][xx] = r.get("fill")
    for y in range(n):
        for x in range(n):
            want = PAL[rows[y][x]]
            assert got[y][x] == (None if want == "transparent" else want), (path, x, y, got[y][x], want)


def write_rgb(path, w, h, p):
    raw = b"".join(b"\x00" + bytes(c for v in p[y * w:(y + 1) * w] for c in v) for y in range(h))
    ck = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    open(path, "wb").write(b"\x89PNG\r\n\x1a\n" + ck(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + ck(b"IDAT", zlib.compress(raw, 9)) + ck(b"IEND", b""))
    assert read_png(path) == (w, h, p), path


g16, g32 = json.load(open(G16)), json.load(open(G32))
assert g16["palette"] == g32["palette"], "the 16 and 32 grids must share one palette"
PAL, R16, R32 = g32["palette"], g16["rows"], g32["rows"]
assert (len(R16), len(R16[0]), len(R32), len(R32[0])) == (16, 16, 32, 32)
made = {}
PX.png(f"{OUT}/favicon-16.png", PAL, R16, 1)  # px.py stops with a message on a ragged row or an unknown key
made["favicon-16"] = check(f"{OUT}/favicon-16.png", g16, 1)
for s in (1, 2, 4, 8):
    name = "favicon-32" if s == 1 else f"icon-{32 * s}"
    PX.png(f"{OUT}/{name}.png", PAL, R32, s)
    made[name] = check(f"{OUT}/{name}.png", g32, s)
PX.png(f"{M}/agent-gateway-mascot.png", PAL, R32, 16)
check(f"{M}/agent-gateway-mascot.png", g32, 16)
PX.svg(f"{M}/agent-gateway-mascot.svg", PAL, [R32], 400)
check_svg(f"{M}/agent-gateway-mascot.svg", R32)

# avatar: GitHub shows org and bot avatars as rounded squares, so the art's bounding box should sit in the middle.
# Right in the middle, Yett's left foot falls outside a circle crop (the art's top-left corner is empty), so try every
# even offset that keeps all of the art inside the circle and keep the one whose bounding box is most centred
ext = []  # the leftmost and rightmost pixel corners of each art row: the farthest corner from any centre is among them
for y, r in enumerate(R32):
    xs = [x for x, c in enumerate(r) if PAL[c] != "transparent"]
    if xs: ext += [(min(xs), y), (min(xs), y + 1), (max(xs) + 1, y), (max(xs) + 1, y + 1)]
far = lambda ox, oy: max(math.hypot(ox + x * AV_S - AV_N / 2, oy + y * AV_S - AV_N / 2) for x, y in ext)
even = range(0, AV_N - 32 * AV_S + 1, 2)  # even offsets keep every 2x2 block of the half-size preview inside one art pixel
bx0, bx1 = min(x for x, _ in ext) * AV_S, max(x for x, _ in ext) * AV_S  # the art's bounding box at scale
by0, by1 = min(y for _, y in ext) * AV_S, max(y for _, y in ext) * AV_S
skew = lambda ox, oy: (abs(2 * ox + bx0 + bx1 - AV_N), abs(2 * oy + by0 + by1 - AV_N))  # |left - right|, |top - bottom| margins
# shortcut: GitHub shows user avatars as circles; every art pixel corner must sit inside the inscribed circle, 8 px in
fits = [(a, b) for a in even for b in even if far(a, b) <= AV_N / 2 - 8]
assert fits, "no even offset keeps all of the art inside the circle"
ox, oy = min(fits, key=lambda o: (max(skew(*o)), skew(*o)[1]))  # on a tie, the one most centred top to bottom
cells = [[AV_BG] * AV_N for _ in range(AV_N)]
for y, r in enumerate(R32):
    for x, c in enumerate(r):
        if PAL[c] == "transparent": continue
        for dy in range(AV_S):
            cells[oy + y * AV_S + dy][ox + x * AV_S:ox + (x + 1) * AV_S] = c * AV_S
PX.png(f"{OUT}/avatar-460.png", PAL, ["".join(r) for r in cells], 1)
made["avatar-460"] = check(f"{OUT}/avatar-460.png", g32, AV_S, ox, oy, AV_N, AV_BG)
print(f"avatar: scale {AV_S}, offset ({ox},{oy}), farthest art corner {far(ox, oy):.1f}px from centre (circle r={AV_N // 2})")

# preview: each file at 1x on white, GitHub dark, light and dark browser tab bars; the favicons also at 4x nearest.
# It is painted from the grids, not from the files, and the files were checked against the grids above.
BGS = [(255, 255, 255), (13, 17, 23), (222, 225, 230), (53, 54, 58)]
items = [("favicon-16", 1), ("favicon-16", 4), ("favicon-32", 1), ("favicon-32", 4), ("icon-64", 1), ("icon-128", 1), ("icon-256", 1)]
W = sum(made[n][0] * s for n, s in items) + 8 * (len(items) + 1)
BH = 256 + 16
img = [bg for bg in BGS for _ in range(W * BH)]
for bi in range(len(BGS)):
    x0 = 8
    for n, s in items:
        rows = R16 if n == "favicon-16" else R32
        k = made[n][0] // len(rows) * s  # screen px per art px
        for y in range(len(rows) * k):
            for x in range(len(rows) * k):
                c = PAL[rows[y // k][x // k]]
                if c != "transparent": img[(bi * BH + 8 + y) * W + x0 + x] = rgba(c)[:3]
        x0 += made[n][0] * s + 8
write_rgb(f"{OUT}/preview-icons.png", W, BH * len(BGS), img)

# preview-avatar: the avatar at half size (box filter, like a browser), square and circle-cropped
aw, _, ap = made["avatar-460"]
q, A = 2, aw // 2
AW = 8 + 2 * (A + 8)
av = [(255, 255, 255)] * (AW * (A + 16))
for y in range(A):
    for x in range(A):
        cs = [ap[(y * q + j) * aw + x * q + i] for j in range(q) for i in range(q)]
        c = tuple(sum(v[k] for v in cs) // len(cs) for k in range(3))
        gx, gy = (x * q - ox) // AV_S, (y * q - oy) // AV_S  # the box filter must keep each art pixel's exact colour
        inside = x * q >= ox and y * q >= oy and gx < 32 and gy < 32 and PAL[R32[gy][gx]] != "transparent"
        assert c == rgba(PAL[R32[gy][gx] if inside else AV_BG])[:3], ("preview-avatar", x, y, c)
        av[(8 + y) * AW + 8 + x] = c
        if math.hypot(x + .5 - A / 2, y + .5 - A / 2) <= A / 2:
            av[(8 + y) * AW + 16 + A + x] = c
write_rgb(f"{OUT}/preview-avatar.png", AW, A + 16, av)
print("ok:", ", ".join(f"{n} {v[0]}px" for n, v in made.items()), "+ agent-gateway-mascot 512px and svg + 2 previews")
