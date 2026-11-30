"""Poses of Yett, the agent-gateway mascot: happy (the default), checking, blocking and sleeping.

Each pose is the master, master/grid32.json, plus changes painted at fixed pixel positions. Every change lists the
colour that the master must hold under each pixel it paints, so a later edit to the master stops this script with
an error instead of quietly breaking a pose. The body never moves, so the poses swap in place. Each pose is also
checked for new stray pixels and for new pixels with no Ink outline, unless a change plans them.

Run from mascot/: python3 -I poses/build.py   (Python 3 standard library only; the script finds the mascot folder from
its own path, so any working folder will do)

It writes poses/<pose>.json, renders each one with tools/px.py to poses/<pose>.png (16x, 512 px) and
poses/<pose>.svg, and makes poses/review/sheet.png with tools/sheet.py: each pose at 1x, 2x and 4x on white and on
GitHub dark, and as a solid silhouette. Then it reads every file back and checks it pixel for pixel against the
grids. It stops at the first mismatch.
"""
# Adapted from agentbox mascot/poses/build.py (https://github.com/dbabi/agentbox, Apache-2.0, same owner).
import json, os, re, struct, subprocess, sys, zlib

if not __debug__: sys.exit("run without -O: the pixel checks are asserts")
M = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # the mascot/ dir
OUT = f"{M}/poses"
N = 32
master = json.load(open(f"{M}/master/grid32.json"))
PAL, BASE = master["palette"], master["rows"]


def check_grid(name, rows):
    assert len(rows) == N and all(len(r) == N for r in rows), f"{name}: not {N}x{N}"
    bad = {c for r in rows for c in r} - set(PAL)
    assert not bad, f"{name}: {sorted(bad)} not in the palette"
    edge = rows[0] + rows[-1] + "".join(r[0] + r[-1] for r in rows)
    assert set(edge) == {"."}, f"{name}: the 1 px empty border is broken"


check_grid("master", BASE)
assert all(v == "transparent" or re.fullmatch(r"#[0-9a-fA-F]{6}", v) for v in PAL.values()), "palette: want #rrggbb"


def at(rows, x, y):
    return rows[y][x] if 0 <= x < N and 0 <= y < N else "."


def lone(rows):
    """Pixels that touch no pixel of their own colour, not even at a corner."""
    return {(x, y, c) for y, r in enumerate(rows) for x, c in enumerate(r) if c != "." and
            all(at(rows, x + i, y + j) != c for i in (-1, 0, 1) for j in (-1, 0, 1) if i or j)}


def bare(rows):
    """Coloured pixels with a side on the background: no Ink outline between them and it."""
    return {(x, y, c) for y, r in enumerate(rows) for x, c in enumerate(r) if c not in ".o" and
            any(at(rows, x + i, y + j) == "." for i, j in ((1, 0), (-1, 0), (0, 1), (0, -1)))}


def edit(x0, y0, picture, line=False):
    """One change, top-left at x0,y0. Each line of `picture` is a row of the master as it must be, then the same
    row as the pose paints it. '_' (in both) keeps the pixel. line=True marks 1 px lines with no outline: the sleep
    Zs, the "!", the song arcs, the iron bars and the magnifier handle. Only those may touch the background directly."""
    rows = [r.split() for r in picture.strip().splitlines()]
    assert all(len(r) == 2 and len(r[0]) == len(r[1]) for r in rows), f"edit at ({x0},{y0}): want 'was to' rows"
    return x0, y0, rows, line


def pose(name, *edits, lone_ok=()):
    g = [list(r) for r in BASE]
    painted, lines = set(), set()
    for x0, y0, rows, line in edits:
        for dy, (was, to) in enumerate(rows):
            for dx, (w, c) in enumerate(zip(was, to)):
                x, y = x0 + dx, y0 + dy
                assert (w == "_") == (c == "_"), f"{name}: ({x},{y}): '_' in one column only"
                if c == "_":
                    continue
                assert 0 < x < N - 1 and 0 < y < N - 1, f"{name}: ({x},{y}) is on or past the empty border"
                assert c in PAL and w in PAL, f"{name}: ({x},{y}): {w!r} or {c!r} not in the palette"
                assert (x, y) not in painted, f"{name}: ({x},{y}) is painted twice"
                assert BASE[y][x] == w, (f"{name}: ({x},{y}) is {BASE[y][x]!r} in the master, the pose expects {w!r}. "
                                         "The master changed: move or redraw this change")
                g[y][x] = c
                painted.add((x, y))
                if line:
                    lines.add((x, y))
    rows = ["".join(r) for r in g]
    check_grid(name, rows)
    stray = lone(rows) - lone(BASE)
    assert {(x, y) for x, y, _ in stray} == set(lone_ok), \
        f"{name}: lone pixels {sorted(stray)}, planned {sorted(lone_ok)}"
    unlined = sorted((x, y, c) for x, y, c in bare(rows) - bare(BASE) if (x, y) not in lines)
    assert not unlined, f"{name}: pixels with no outline: {unlined}"
    return rows


# Each eye: 4 x 5 Ink with two catchlights, left eye at (6,16), right eye at (15,16). Mouth: a small v at (11,20).
LOOK_UP_RIGHT = """
    fffff foooo
    oooof fohoo
    ohoof foooo
    oooof fooso
    oosof ffoof
    foof_ ffff_
"""
CLOSED_EYE = """
    oooo ffff
    ohoo ffff
    oooo offo
    ooso foof
    foof ffff
"""

happy = pose("happy")

checking = pose(
    "checking",
    edit(6, 15, LOOK_UP_RIGHT), edit(15, 15, LOOK_UP_RIGHT),  # eyes 1 px up and right, on the magnifier
    edit(11, 20, """
        ofof fofo
        foff ffof
    """),                                                      # the mouth moves 1 px right with the eyes
    edit(14, 4, "y o"),                                        # the canary's eye opens wide: alert
    edit(21, 1, """
        . s
        . s
        . s
        _ _
        . s
    """, line=True),                                           # and a "!" by its beak
    edit(25, 1, """
        _...._ _oooo_
        ...... ohhtto
        ...... ohttto
        ...... otttso
        ...... otttso
        _...._ _oooo_
    """),                                                      # magnifier: glass lit top-left, shade on the right
    edit(23, 6, """
        __. __G
        _._ _G_
        s__ G__
    """, line=True),                                           # its brass handle, held at the right merlon's corner
    lone_ok=[(8, 16), (9, 18), (17, 16), (18, 18),             # the catchlights, moved with the eyes
             (21, 5)],                                         # the dot of the "!"
)

blocking = pose(
    "blocking",
    edit(6, 16, "oooo ooff"), edit(15, 16, "oooo ffoo"),      # brows down: each eye drops the inner half of its top
    edit(11, 20, """
        ofo fff
        fof ooo
    """),                                                      # a flat, stubborn mouth
    edit(6, 1, """
        _..__ _oo__
        ...._ oyyo_
        ..... oyygo
        _...o _oggg
        __.__ __o__
    """),                                                      # the canary flaps: a wing up, lit top-left
    edit(20, 1, """
        __._ __s_
        .__. s__s
        _._. _s_s
        .__. s__s
        __._ __s_
    """, line=True),                                           # and sings the alarm
    edit(10, 25, """
        _._._ _d_d_
        ..... ddddd
        _._._ _d_d_
        _._._ _d_d_
        _._._ _d_d_
    """, line=True),                                           # the yett swings shut: iron bars across the arch
)

sleeping = pose(
    "sleeping",
    edit(6, 16, CLOSED_EYE), edit(15, 16, CLOSED_EYE),
    edit(11, 20, """
        ofo fff
        fof fof
    """),                                                      # a tiny breathing mouth
    edit(21, 22, "m d"),                                       # mint light off: standby
    edit(14, 3, "oy oo"),                                      # the canary sleeps too: its eye is a closed line
    edit(20, 2, """
        .... ssss
        __._ __s_
        _.__ _s__
        .... ssss
    """, line=True),                                           # z, then Z
    edit(26, 1, """
        ..... sssss
        ___._ ___s_
        __.__ __s__
        _.___ _s___
        ..... sssss
    """, line=True),
    lone_ok=[(12, 21), (21, 22)],                              # the mouth and the mint light, off
)

POSES = {"happy": happy, "checking": checking, "blocking": blocking, "sleeping": sleeping}
assert happy == BASE  # happy is the master, pixel for pixel

for name, rows in POSES.items():
    json.dump({"palette": PAL, "rows": rows}, open(f"{OUT}/{name}.json", "w"), indent=1)
    subprocess.run([sys.executable, "-I", f"{M}/tools/px.py", f"{OUT}/{name}.json", f"{OUT}/{name}", "--scale", "16"],
                   check=True)
os.makedirs(f"{OUT}/review", exist_ok=True)
subprocess.run([sys.executable, "-I", f"{M}/tools/sheet.py", f"{OUT}/review/sheet.png",
                *[f"{OUT}/{name}.json" for name in POSES]], check=True)


# Read every output back and compare it with the grids.
def read_png(path):
    """Decode the plain PNGs that px.py (RGBA) and sheet.py (RGB) write: 8 bit, no interlace, filter 0 on every row."""
    d = open(path, "rb").read()
    assert d[:8] == b"\x89PNG\r\n\x1a\n", f"{path}: not a PNG"
    i, idat, hdr = 8, b"", None
    while i < len(d):
        n, t = struct.unpack(">I4s", d[i:i + 8])
        if t == b"IHDR":
            hdr = struct.unpack(">IIBBBBB", d[i + 8:i + 21])
        if t == b"IDAT":
            idat += d[i + 8:i + 8 + n]
        i += 12 + n
    w, h, depth, ctype, _, _, lace = hdr
    assert depth == 8 and ctype in (2, 6) and lace == 0, f"{path}: unexpected PNG header {hdr}"
    bpp = 4 if ctype == 6 else 3
    raw, st = zlib.decompress(idat), bpp * w + 1
    assert len(raw) == st * h and all(raw[y * st] == 0 for y in range(h)), f"{path}: unexpected PNG data"
    return w, h, [tuple(raw[y * st + 1 + bpp * x:y * st + 1 + bpp * (x + 1)]) for y in range(h) for x in range(w)]


def same(path, w, got, want):
    assert len(got) == len(want), f"{path}: {len(got)} pixels, want {len(want)}"
    bad = next((i for i, (a, b) in enumerate(zip(got, want)) if a != b), None)
    assert bad is None, f"{path}: pixel ({bad % w},{bad // w}) is {got[bad]}, the grid says {want[bad]}"


RGB = {k: None if v == "transparent" else tuple(int(v[i:i + 2], 16) for i in (1, 3, 5)) for k, v in PAL.items()}
RGBA = {k: (0, 0, 0, 0) if v is None else v + (255,) for k, v in RGB.items()}
RECT = re.compile(r'<rect x="(\d+)" y="(\d+)" width="(\d+)" height="1" fill="(#[0-9a-fA-F]{6})"/>')
HEAD = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {N} {N}" shape-rendering="crispEdges">'
for name, rows in POSES.items():
    assert json.load(open(f"{OUT}/{name}.json")) == {"palette": PAL, "rows": rows}, f"{name}.json"

    w, h, got = read_png(f"{OUT}/{name}.png")
    assert (w, h) == (N * 16, N * 16), f"{name}.png is {w}x{h}, want {N * 16}x{N * 16}"
    same(f"{name}.png", w, got, [RGBA[rows[y // 16][x // 16]] for y in range(h) for x in range(w)])

    svg = open(f"{OUT}/{name}.svg").read()
    assert svg.startswith(HEAD) and svg.endswith("</svg>"), f"{name}.svg: unexpected frame"
    cells, pos = [[None] * N for _ in range(N)], len(HEAD)
    for m in RECT.finditer(svg, pos):
        assert m.start() == pos, f"{name}.svg: unexpected text at {pos}"
        x, y, n = map(int, m.groups()[:3])
        for xx in range(x, x + n):
            assert cells[y][xx] is None, f"{name}.svg: ({xx},{y}) drawn twice"
            cells[y][xx] = m[4].lower()
        pos = m.end()
    assert pos == len(svg) - len("</svg>"), f"{name}.svg: unexpected text at {pos}"
    assert cells == [[None if PAL[c] == "transparent" else PAL[c].lower() for c in r] for r in rows], \
        f"{name}.svg: the rects do not match the grid"

# The sheet, laid out as tools/sheet.py documents it: one column per pose with 1x, 2x and 4x side by side, 8 px
# margins and gaps; three bands of 4 * 32 + 16 px: white, GitHub dark, and white with a black silhouette at 4x.
w, h, got = read_png(f"{OUT}/review/sheet.png")
cw, bh, grids = N * 7 + 8 * 2 + 16, N * 4 + 16, list(POSES.values())
assert (w, h) == (cw * len(grids), bh * 3), f"review/sheet.png is {w}x{h}: did tools/sheet.py change its layout?"
want = []
for bg in ((255, 255, 255), (13, 17, 23), (255, 255, 255)):
    want += [bg] * (bh * w)
for b, solid in enumerate((None, None, (0, 0, 0))):
    for i, rows in enumerate(grids):
        for s, dx in ((1, 0), (2, N + 8), (4, N * 3 + 16)):
            if solid and s != 4:
                continue
            x0, y0 = i * cw + 8 + dx, b * bh + 8
            for y in range(N * s):
                for x in range(N * s):
                    c = RGB[rows[y // s][x // s]]
                    if c:
                        want[(y0 + y) * w + x0 + x] = solid or c
same("review/sheet.png", w, got, want)
print("ok:", ", ".join(POSES), f"as json, png ({N * 16} px) and svg; review/sheet.png ({w}x{h})")
