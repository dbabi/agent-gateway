"""README banner and GitHub social preview for agent-gateway, with Yett. Stdlib only.
Run: python3 -I banner-src/build.py   (from mascot/; it finds its files from its own path, so any folder works)

Each image is one pixel grid in Yett's own palette (master/grid32.json), rendered with tools/px.py --scale 8:
  mascot/banner.png          160x40 grid -> 1280x320 (the rounded corners are transparent)
  mascot/social-preview.png  160x80 grid -> 1280x640 (fully opaque: some sites draw transparency black)
Every art pixel is 8x8 screen pixels, including Yett (the master 32x32 grid at 1x), so no element is drawn at a
different pixel size. The wordmark "agent-gateway" and the tagline are drawn here as pixels.
Also writes banner-src/banner.json, banner-src/social-preview.json and banner-src/preview.png (the banner on a
light and a dark README at 4x, the README size, and the social preview at half size).
Every PNG it writes is read back and checked pixel by pixel against its grid. Any mismatch stops the build with an
AssertionError."""
# Adapted from agentbox mascot/banner-src/build.py (github.com/dbabi/agentbox, Apache-2.0, same owner).
import json, os, struct, subprocess, sys, zlib

if not __debug__: sys.exit("run without -O: the pixel checks are asserts")
M = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # the mascot/ dir
SRC = f"{M}/banner-src"
SCALE = 8
with open(f"{M}/master/grid32.json") as fh:
    g = json.load(fh)
PAL = g["palette"]
assert len(g["rows"]) == 32 and all(len(r) == 32 for r in g["rows"]), "master/grid32.json must be 32x32"
_ys = [y for y, r in enumerate(g["rows"]) if r.strip(".")]
_xs = [x for r in g["rows"] for x, c in enumerate(r) if c != "."]
ART = [r[min(_xs):max(_xs) + 1] for r in g["rows"][min(_ys):max(_ys) + 1]]  # Yett's tight art box: 29x30
AW, AH = len(ART[0]), len(ART)
_foot = [i for i, c in enumerate(ART[-1]) if c != "."]
SHADOW = range(_foot[0], _foot[-1] + 4)  # 1px of t under the feet, nudged right: the light comes from the top-left
_mass = [i for r in ART for i, c in enumerate(r) if c != "."]
MASS_X = sum(_mass) / len(_mass)  # Yett's visual centre, x (the key hangs on its right, so not the box centre)

# Wordmark font, same build as agentbox's: lit top edges, Ink outline, dark counters, drop shadow to the bottom-right.
# agentbox's letters are 8 wide with 3px stems: "agent-gateway" in them is 141px, and Yett is 29, so the two do not
# fit side by side in 160. These are the same shapes cut down to 2px stems and 1px counters: x-height 10, 5 wide
# (w 8, hyphen 3), so the wordmark is 105 wide. Entries: (top row relative to the x-height top, rows).
WORD = {
    "a": (0, [".###.", "#####", "...##", "...##", ".####", "#####", "##.##", "##.##", "#####", ".####"]),
    "g": (0, [".####", "#####", "##.##", "##.##", "##.##", "##.##", "##.##", "##.##", "#####", ".####",
              "...##", "...##", "####.", "###.."]),
    "e": (0, [".###.", "#####", "##.##", "##.##", "#####", "#####", "##...", "##...", "#####", ".####"]),
    "n": (0, ["####.", "#####", "##.##", "##.##", "##.##", "##.##", "##.##", "##.##", "##.##", "##.##"]),
    "t": (-3, [".##..", ".##..", ".##..", "#####", "#####", ".##..", ".##..", ".##..", ".##..", ".##..", ".##..",
               ".####", "..###"]),
    "w": (0, ["##.##.##", "##.##.##", "##.##.##", "##.##.##", "##.##.##", "##.##.##", "##.##.##", "##.##.##",
              "########", ".##..##."]),
    "y": (0, ["##.##", "##.##", "##.##", "##.##", "##.##", "##.##", "##.##", "##.##", "#####", ".####",
              "...##", "...##", "####.", "###.."]),
    "-": (4, ["###", "###"]),
}
LETTER_GAP = 3  # body gap: outline, 1px of background (the drop shadow), outline
# t's stem stands 2px in from the right of its box, so a hyphen after it looks pushed toward the g. Move the hyphen
# 1px left and the g 1px right: then the outlines on each side of the hyphen are 2px apart
KERN = {("t", "-"): -1, ("-", "g"): 1}
WORDMARK = "agent-gateway"

# Tagline font: agentbox's 3x5 caps (M, N, W wider), plus K (4 wide, so it is not read as H) and Y.
# A space is 1px, so words sit 3px apart.
TINY = {
    "A": [".#.", "#.#", "###", "#.#", "#.#"], "C": [".##", "#..", "#..", "#..", ".##"], "D": ["##.", "#.#", "#.#", "#.#", "##."],
    "E": ["###", "#..", "##.", "#..", "###"], "F": ["###", "#..", "##.", "#..", "#.."], "G": [".##", "#..", "#.#", "#.#", ".##"],
    "H": ["#.#", "#.#", "###", "#.#", "#.#"], "I": ["###", ".#.", ".#.", ".#.", "###"], "M": ["#...#", "##.##", "#.#.#", "#...#", "#...#"],
    "N": ["#..#", "##.#", "#.##", "#..#", "#..#"], "O": [".#.", "#.#", "#.#", "#.#", ".#."], "R": ["##.", "#.#", "##.", "#.#", "#.#"],
    "S": [".##", "#..", ".#.", "..#", "##."], "T": ["###", ".#.", ".#.", ".#.", ".#."], " ": [".", ".", ".", ".", "."],
    "K": ["#..#", "#.#.", "##..", "#.#.", "#..#"], "Y": ["#.#", "#.#", ".#.", ".#.", ".#."],
}
# True of the project: the gateway holds the real keys, and the agent gets only a placeholder.
TAGLINE = "THE KEYS STAY AT THE GATE"
TAG_INK = "o"  # Ink: 13.8:1 on h. Yett's deepest teal, d, is only 4.47:1, under WCAG's 4.5:1 for small text
BG = "h"
CLEAR = 4  # art pixels of empty space inside every edge: a 1.91:1 link card crops about 3.6 from each side
N4 = ((1, 0), (-1, 0), (0, 1), (0, -1))

for _font, _h in ((WORD, None), (TINY, 5)):
    for _ch, _v in _font.items():
        _rows = _v[1] if _h is None else _v
        assert len({len(r) for r in _rows}) == 1 and set("".join(_rows)) <= set("#."), ("bad glyph", _ch)
        assert _h is None or len(_rows) == _h, ("bad glyph height", _ch)


def ring(pix):
    """4-neighbour outline: convex corners stay cut, as on the mascot"""
    return {(x + dx, y + dy) for x, y in pix for dx, dy in N4} - pix


def fill_holes(pix):
    xs, ys = [x for x, _ in pix], [y for _, y in pix]
    x0, x1, y0, y1 = min(xs) - 1, max(xs) + 1, min(ys) - 1, max(ys) + 1
    outside, todo = set(), [(x0, y0)]
    while todo:
        p = todo.pop()
        if p in outside or p in pix or not (x0 <= p[0] <= x1 and y0 <= p[1] <= y1): continue
        outside.add(p)
        todo += [(p[0] + dx, p[1] + dy) for dx, dy in N4]
    return {(x, y) for x in range(x0, x1 + 1) for y in range(y0, y1 + 1)} - outside


def wordmark(word):
    """teal letters like Yett's body: fill f, lit top edges t, outline o, dark counters, drop shadow t at (1,1)"""
    letters, x = [], 0
    for i, ch in enumerate(word):
        top, rows = WORD[ch]
        letters.append({(x + i2, top + j) for j, r in enumerate(rows) for i2, c in enumerate(r) if c == "#"})
        x += len(rows[0]) + LETTER_GAP + KERN.get((ch, word[i + 1:i + 2]), 0)
    for a, b in zip(letters, letters[1:]):  # every letter keeps its own outline: no shared or touching outlines
        assert not ring(a) & (ring(b) | b), "letters too close"
    body = set().union(*letters)
    solid = set().union(*map(fill_holes, letters))
    edge = ring(solid)
    out = {(x + 1, y + 1): "t" for x, y in solid | edge}  # light comes from the top-left
    out.update({p: "o" for p in edge | (solid - body)})
    out.update({(x, y): "t" if (x, y - 1) not in solid else "f" for x, y in body})
    return normalise(out)


def tiny(s):
    out, x = {}, 0
    for ch in s:
        rows = TINY[ch]
        out.update({(x + i, j): "#" for j, r in enumerate(rows) for i, c in enumerate(r) if c == "#"})
        x += len(rows[0]) + 1
    return out


def normalise(d):
    x0, y0 = min(x for x, _ in d), min(y for _, y in d)
    return {(x - x0, y - y0): c for (x, y), c in d.items()}


def size(d):
    return max(x for x, _ in d) + 1, max(y for _, y in d) + 1


def canvas(w, h):
    return [[BG] * w for _ in range(h)]


def put(cv, d, ox, oy, colour=None):
    for (x, y), c in d.items():
        X, Y = ox + x, oy + y
        assert 0 <= X < len(cv[0]) and 0 <= Y < len(cv), ("off the canvas", X, Y)
        assert cv[Y][X] == BG, ("overlap", X, Y)  # nothing lands on art, on a shadow or on other text
        cv[Y][X] = colour or c


def mascot(cv, x, y):
    put(cv, {(i, AH): "t" for i in SHADOW}, x, y)  # ground shadow under the feet
    put(cv, {(i, j): c for j, r in enumerate(ART) for i, c in enumerate(r) if c != "."}, x, y)


def check_mascot(rows, x, y):
    """Yett is in the grid exactly as in the master, at 1x"""
    for j, r in enumerate(ART):
        for i, c in enumerate(r):
            assert c == "." or rows[y + j][x + i] == c, ("Yett changed", x + i, y + j)


def check_clear(rows, name):
    W, H = len(rows[0]), len(rows)
    art = [(x, y) for y, r in enumerate(rows) for x, c in enumerate(r) if c not in (BG, ".")]
    assert min(x for x, _ in art) >= CLEAR and max(x for x, _ in art) < W - CLEAR, (name, "too close to a side")
    assert min(y for _, y in art) >= CLEAR and max(y for _, y in art) < H - CLEAR, (name, "too close to top/bottom")


WM = wordmark(WORDMARK)
WW, WH = size(WM)  # the last column and row are drop shadow; the Ink ends 1px before
TAG = tiny(TAGLINE)
TW, TH = size(TAG)
GAP = 7  # Yett's art box (the key ring) to the wordmark
LINE = 4  # wordmark box (descender outline and shadow) to the tagline


def banner():
    W, H = 160, 40
    cv = canvas(W, H)
    # centre the Ink, Yett's left outline to the wordmark's right outline (its drop shadow is 1px past that)
    x = (W - (AW + GAP + WW - 1)) // 2
    y = (H - AH) // 2
    mascot(cv, x, y)
    block = WH + LINE + TH
    by = y + (AH + 1 - block) // 2  # wordmark + tagline centred on Yett and its ground shadow
    put(cv, WM, x + AW + GAP, by)
    put(cv, TAG, x + AW + GAP, by + WH + LINE, TAG_INK)  # tagline left-aligned under the wordmark
    for cx, cy in ((0, 0), (1, 0), (0, 1)):  # 2px rounded corners
        for X, Y in ((cx, cy), (W - 1 - cx, cy), (cx, H - 1 - cy), (W - 1 - cx, H - 1 - cy)): cv[Y][X] = "."
    return cv, (x, y)


def social():
    """Yett on top, then the wordmark and the tagline, all centred, with no frame. agentbox's social preview puts the
    mascot beside the wordmark inside a frame 5px in. Here that row is 140 wide: only 4px on each side inside it."""
    W, H = 160, 80
    cv = canvas(W, H)
    S1, S2 = 3, 4  # ground shadow to wordmark, wordmark box to tagline
    tot = AH + 1 + S1 + WH + S2 + TH
    y = (H - tot) // 2
    x = round((W - 1) / 2 - MASS_X)
    mascot(cv, x, y)
    wy = y + AH + 1 + S1
    put(cv, WM, (W - (WW - 1)) // 2, wy)
    put(cv, TAG, (W - TW) // 2, wy + WH + S2, TAG_INK)
    return cv, (x, y)


def read_png(path):  # the PNGs this build writes: 8-bit RGB or RGBA, filter 0 on every row
    with open(path, "rb") as fh:
        d = fh.read()
    assert d[:8] == b"\x89PNG\r\n\x1a\n", path
    w, h, depth, ctype = struct.unpack(">IIBB", d[16:26])
    assert depth == 8 and ctype in (2, 6), path
    n = 4 if ctype == 6 else 3
    idat, i = b"", 8
    while i < len(d):
        k = struct.unpack(">I", d[i:i + 4])[0]
        if d[i + 4:i + 8] == b"IDAT": idat += d[i + 8:i + 8 + k]
        i += 12 + k
    raw, st = zlib.decompress(idat), n * w + 1
    assert len(raw) == st * h and all(raw[y * st] == 0 for y in range(h)), path
    return w, h, lambda x, y: tuple(raw[y * st + 1 + n * x:y * st + 1 + n * x + n]) + ((255,) if n == 3 else ())


def rgba(v):
    return (0, 0, 0, 0) if v == "transparent" else tuple(int(v[i:i + 2], 16) for i in (1, 3, 5)) + (255,)


def render(name, cv, want, opaque):
    rows = ["".join(r) for r in cv]
    assert set("".join(rows)) <= set(PAL), (name, "colour outside Yett's palette")
    path = f"{SRC}/{name}.json"
    with open(path, "w") as fh:
        json.dump({"palette": PAL, "rows": rows}, fh, indent=0)
    subprocess.run([sys.executable, "-I", f"{M}/tools/px.py", path, f"{M}/{name}", "--scale", str(SCALE)], check=True)
    os.remove(f"{M}/{name}.svg")  # only the PNG is a deliverable; the JSON re-renders the SVG if ever needed
    w, h, at = read_png(f"{M}/{name}.png")
    assert (w, h) == want == (len(rows[0]) * SCALE, len(rows) * SCALE), (name, w, h)
    for y in range(h):  # pixel-perfect: every screen pixel is exactly its grid cell's palette colour
        for x in range(w):
            assert at(x, y) == rgba(PAL[rows[y // SCALE][x // SCALE]]), (name, x, y)
    if opaque:
        assert "." not in "".join(rows), (name, "not opaque")
    else:  # only the 2px rounded corners are transparent
        W, H = len(rows[0]), len(rows)
        corners = {(X, Y) for cx, cy in ((0, 0), (1, 0), (0, 1))
                   for X, Y in ((cx, cy), (W - 1 - cx, cy), (cx, H - 1 - cy), (W - 1 - cx, H - 1 - cy))}
        assert {(x, y) for y, r in enumerate(rows) for x, c in enumerate(r) if c == "."} == corners, name
    check_clear(rows, name)
    return rows


def preview(banner_rows, social_rows):
    """README mock: the banner at 4px per art pixel (width="640" in the README) on white and on GitHub dark,
    then the social preview at 4px (half size) on GitHub dark"""
    pal = {k: rgba(v) for k, v in PAL.items()}
    white, dark = (255, 255, 255), (13, 17, 23)
    s, pad = 4, 24
    bw, bh = 160 * s, 40 * s
    W = bw + 2 * pad
    H = 2 * (bh + 2 * pad) + 80 * s + 2 * pad
    page = lambda y: white if y < bh + 2 * pad else dark
    px = [[page(y)] * W for y in range(H)]
    spots = [(banner_rows, pad, pad), (banner_rows, pad, bh + 3 * pad), (social_rows, pad, 2 * (bh + 2 * pad) + pad)]
    for rows, ox, oy in spots:
        for y in range(len(rows) * s):
            for x in range(len(rows[0]) * s):
                c = pal[rows[y // s][x // s]]
                if c[3]: px[oy + y][ox + x] = c[:3]
    raw = b"".join(b"\x00" + bytes(c for p in r for c in p) for r in px)
    ck = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    png = b"\x89PNG\r\n\x1a\n" + ck(b"IHDR", struct.pack(">IIBBBBB", W, H, 8, 2, 0, 0, 0)) + ck(b"IDAT", zlib.compress(raw, 9)) + ck(b"IEND", b"")
    with open(f"{SRC}/preview.png", "wb") as fh:
        fh.write(png)
    # read it back: each image block is its grid at 4x, the page shows through only where the grid is transparent
    w, h, at = read_png(f"{SRC}/preview.png")
    assert (w, h) == (W, H)
    inside = {}
    for rows, ox, oy in spots:
        for y in range(len(rows) * s):
            for x in range(len(rows[0]) * s):
                c = pal[rows[y // s][x // s]]
                inside[(ox + x, oy + y)] = c if c[3] else page(oy + y) + (255,)
    for y in range(H):
        for x in range(W):
            assert at(x, y) == inside.get((x, y), page(y) + (255,)), ("preview", x, y)


if __name__ == "__main__":
    bcv, (bx, by) = banner()
    scv, (sx, sy) = social()
    b = render("banner", bcv, (1280, 320), opaque=False)
    s = render("social-preview", scv, (1280, 640), opaque=True)
    check_mascot(b, bx, by)
    check_mascot(s, sx, sy)
    preview(b, s)
    print(f"ok: banner.png 1280x320 and social-preview.png 1280x640 pixel-exact against their grids, Yett unchanged at 1x,"
          f" {CLEAR}px clear space, only Yett's palette; preview.png {4 * 160 + 48}x{2 * (160 + 48) + 320 + 48} checked")
