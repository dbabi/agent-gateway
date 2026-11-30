# Yett, the agent-gateway mascot

<p align="center">
<img src="poses/happy.png" alt="Yett, the agent-gateway mascot: a turquoise gatehouse tower with feet, a yellow canary on top and a gold key on a hook at its side" width="128">
<img src="poses/checking.png" alt="Yett checking, with a magnifying glass" width="128">
<img src="poses/blocking.png" alt="Yett blocking: brows down, the canary sings and iron bars close the arch" width="128">
<img src="poses/sleeping.png" alt="Yett asleep" width="128">
</p>

This page is the style guide for Yett: the story, the palette, the sizes, the rules, the files and how to edit them.

## Story

Yett (it sounds like "yet") is a small gatehouse tower with feet. Its name is the Scots word for a gate. In Scotland, an iron yett guarded the door of a tower house. Yett is the sibling of Snib, the [agentbox](https://github.com/dbabi/agentbox) mascot. Snib is the Scots word for the catch on a door.

Yett stands at the gate between the agents and the vendors' model APIs. Every request walks through the arch between its feet, under its nose, and Yett checks it. The gold key stands for the real keys. It hangs on a hook at Yett's side, away from the arch, so it never passes through to the agents: they get only a placeholder key. As each request leaves for the vendor, Yett puts the real key on it. The yellow canary on the middle battlement stands for the canaries: the agent's placeholder key, and decoys planted next to it, such as a fake `GITHUB_TOKEN`. If one of them tries to go out to the vendor, or comes back in a reply, the bird sings and Yett stops it. The canary rides where Snib carries its padlock. When Yett refuses a request, the yett swings shut: iron bars close the arch. The mint light on its side glows while Yett is at work, and goes off when it sleeps. Yett is friendly and small, and a little stubborn: its flat lids give it a doubtful look.

The key, the canary and the arch stand for real features of agent-gateway. Each agent holds only a placeholder key. The gateway holds the real keys and puts the vendor's real key on each request as it leaves for the vendor. It blocks canaries in both directions, and closed schemas check every model API request. See the [README](../README.md) and [STATUS.md](../STATUS.md).

## Palette

Twelve colours and transparent. Every file in [Use these](#use-these) uses only these. The key is the character that stands for the colour in the grid JSON files.

`o`, `h`, `p`, `g`, `G` and `m` are the same as Snib's. The body ramp uses Snib's keys `t`, `f`, `s` and `d`, with turquoise in place of purple. `y` and `b` are new, for the canary.

| Key | Hex | Name | Use |
|---|---|---|---|
| `o` | `#2a1f45` | Ink | The 1 px outline of the body, canary, key, feet and props, and of the hole in the key. Eyes, mouth and the canary's eye. In the banner: the outline and counters of the wordmark letters, and the tagline. |
| `h` | `#f6f2ff` | Highlight | The lit corner of the left battlement, the glint on the front, the eye catchlights, the canary's glint and the two key glints. The lit corner of the magnifier glass. Background of the banner and the social preview. |
| `t` | `#aef0ea` | Light | The tops of the battlements and the floors of the gaps between them. The lit left edges of the body, the battlements and the right leg. Most of the magnifier glass. In the banner and the social preview: the lit top of each letter, the wordmark's drop shadow and the shadow under the feet. |
| `f` | `#5fd0c8` | Body | Front face, and the lit corner of each foot. Wordmark fill. |
| `s` | `#35a3ab` | Shade | Side face, feet, the inner edge of the left leg and the second catchlight in each eye. The shaded side of the magnifier glass. The "!", the song arcs and the sleep Zs. |
| `d` | `#277a8f` | Deep shade | The right edge of the side face, the bottom band and the key hook. The iron bars of the yett and the mint light when it is off. |
| `p` | `#ff8fb8` | Blush | Cheeks, and the canary's cheek. Avatar background. |
| `g` | `#ffcc4d` | Gold | The key. The canary's tail and underside. |
| `G` | `#e0902f` | Gold shade | The shaded right side and lower edge of the key bow. The magnifier handle. |
| `m` | `#7cf5d0` | Mint | The light on the side face, lit. |
| `y` | `#ffe45c` | Canary | The canary's body. |
| `b` | `#ff7a3d` | Beak | The canary's beak. |
| `.` | transparent | | Background. |

Light comes from the top-left. The top and left edges are lit. The right side and the bottom are in shade. Inside the arch, the left leg's inner edge is in shade and the right leg's inner edge is lit. The outline is Ink, not pure black. The key hook is 1 px wide and has no outline: Deep shade is its line, like the shackle of Snib's padlock.

## Sizes

Every art pixel must cover a whole number of screen pixels. So show Yett only at a whole-number multiple of its grid.

| Art | Show it at | Files |
|---|---|---|
| 16 × 16 grid | 16 px, or a whole-number multiple | `icons/favicon-16.png` |
| 32 × 32 grid | 32 px or any multiple: 64, 96, 128, 256, 512 | `icons/favicon-32.png`, `icons/icon-*.png`, `agent-gateway-mascot.png`, `poses/` |
| Banner, 160 × 40 grid | 640 px wide (4x) in a README. The file is 1280 × 320 (8x). | `banner.png` |
| Social preview, 160 × 80 grid | Upload as is: 1280 × 640 (8x). | `social-preview.png` |

- **No CSS (GitHub READMEs and wikis):** use a PNG at least as big as the display size. Set `width` to the PNG width divided by a whole number. For the 512 px files, that is 256, 128, 64 or 32. Never set `width` larger than the PNG.
- **With CSS:** add `image-rendering: pixelated;` before you scale a PNG up. The SVGs scale without blur, but they have no fixed size: always set `width` and `height`, as a multiple of the grid.
- **Minimum size:** 16 px, with the 16 grid. Never show the 32 grid below 32 px. Never make a small icon by shrinking the 32 grid: use `icons/favicon-16.png`. The poses have no 16 px version, so their minimum is 32 px. The banner minimum is 320 px wide (2x). Smaller, the tagline does not read.
- **Clear space:** leave at least 4 art pixels of empty space on every side, counted from the outermost art pixel. At 4x that is 16 px. Every 32-grid file already has at least 1 empty art pixel on each side, so a margin of 3 art pixels around the image is enough: 12 px at 4x. Icons, favicons and the avatar fill their tile on purpose. This rule does not apply to them.

```html
<!-- GitHub README: the 512 px PNG at a quarter, 4 screen px per art pixel -->
<img src="mascot/agent-gateway-mascot.png" alt="Yett, the agent-gateway mascot" width="128">

<!-- favicons -->
<link rel="icon" type="image/png" sizes="16x16" href="favicon-16.png">
<link rel="icon" type="image/png" sizes="32x32" href="favicon-32.png">
```

## Do

- Use the files as they are, at the sizes above.
- Put Yett on a flat background: transparent, white, GitHub dark, or a palette colour. The banner and the social preview use Highlight `#f6f2ff`. The avatar uses Blush `#ff8fb8`.
- Pick the pose that fits the message. The [file list](#use-these) says what each pose is for.
- Write alt text that names Yett, for example `alt="Yett, the agent-gateway mascot, asleep"`.

## Do not

- Do not smooth. No bilinear or bicubic resizing, no anti-aliasing, no blur. Do not save as JPEG or another lossy format: use PNG or SVG.
- Do not scale by a fraction, such as 1.5x or `width="100"`. Do not stretch: both axes get the same scale.
- Do not recolour. Use no colour outside the palette: no tints, gradients, opacity, filters, drop shadows or glows.
- Do not flip or rotate Yett. The light comes from the top-left, and the key hangs on its right side.
- Do not change Yett. Put no text or logo on the body. Keep the canary, the key, the cheeks and the feet.
- Do not put Yett on a photo or a busy background. Unlike Snib, Yett has no die-cut version with a ring.

## Files

### Use these

| File | Size (px) | For |
|---|---|---|
| `agent-gateway-mascot.png` | 512 × 512 | The main image. The README footer shows it at `width="128"`. |
| `agent-gateway-mascot.svg` | 32 × 32 viewBox | Web pages that size it with CSS. |
| `banner.png` | 1280 × 320 | Top of the main README, at `width="640"`. Transparent rounded corners. |
| `social-preview.png` | 1280 × 640 | GitHub repo Settings, Social preview. Fully opaque, because some sites draw transparency as black. |
| `icons/favicon-16.png` | 16 × 16 | Browser tab. Drawn from the 16 grid. |
| `icons/favicon-32.png` | 32 × 32 | Browser tab on high-density screens. |
| `icons/icon-64.png`, `icon-128.png`, `icon-256.png` | 64, 128, 256 | App and document icons: the 32 grid at 2x, 4x and 8x. |
| `icons/avatar-460.png` | 460 × 460 | GitHub org or bot avatar. Yett at 12x on Blush, as centred as it can be while the circle crop keeps all of it. |
| `poses/happy.png`, `.svg` | 512 × 512 (PNG), 32 × 32 viewBox (SVG) | The default. Same pixels as `agent-gateway-mascot.png`. |
| `poses/checking.png`, `.svg` | 512 × 512 (PNG), 32 × 32 viewBox (SVG) | Checks, reviews and loading. Eyes up on a magnifier. The canary is alert, with a "!". |
| `poses/blocking.png`, `.svg` | 512 × 512 (PNG), 32 × 32 viewBox (SVG) | Refused requests, errors and security pages. Brows down and a flat mouth. The canary sings the alarm, and iron bars close the arch. |
| `poses/sleeping.png`, `.svg` | 512 × 512 (PNG), 32 × 32 viewBox (SVG) | Idle, standby and empty states. Eyes shut, Zs, the canary asleep, the mint light off. |

### Sources

| File | What it is |
|---|---|
| `master/grid32.json` | **The master:** Yett on the 32 grid. Every file in the list above comes from it, except `favicon-16.png`. |
| `master/grid16.json` | The 16 grid master, drawn on its own for `favicon-16.png`. It has the same palette as the master and fills its 16 × 16 tile. |
| `tools/px.py` | Renders a grid JSON to PNG and SVG. |
| `tools/sheet.py` | Makes a contact sheet: each grid at 1x, 2x and 4x on white and on GitHub dark, and as a solid silhouette. |
| `icons/build.py` | Makes `icons/` and `agent-gateway-mascot.png` and `.svg`, then checks every output pixel against the grids. |
| `poses/build.py` | Makes `poses/*.json`, renders each pose and makes `poses/review/sheet.png`. Then it checks every output pixel against the grids. |
| `banner-src/build.py` | Makes `banner.png`, `social-preview.png` and `banner-src/preview.png`, and checks every output pixel. It draws the wordmark and tagline letters as pixels. |
| `poses/*.json`, `banner-src/banner.json`, `banner-src/social-preview.json` | Grids that the scripts write. Do not edit them: the next build overwrites them. |
| `tools/sheet.agentbox.py.txt`, `icons/build.agentbox.py.txt`, `poses/build.agentbox.py.txt`, `banner-src/build.agentbox.py.txt` | Unchanged copies of the agentbox scripts that the tools above were adapted from, for reference. The build does not use them. |

`master/grid32.png`, `grid32.svg`, `grid16.png` and `grid16.svg` are renders of the masters, for review.

### Review images

| File | Shows |
|---|---|
| `icons/preview-icons.png` | Each icon at 1x on four backgrounds: white, GitHub dark, and a light and a dark browser tab bar. The favicons also at 4x. |
| `icons/preview-avatar.png` | The avatar at half size, square and circle-cropped. |
| `poses/review/sheet.png` | Each pose at 1x, 2x and 4x on white and GitHub dark, and as a solid silhouette. |
| `banner-src/preview.png` | The banner on a light and a dark README at 4x, and the social preview at half size. |

### Design history

You do not need these files to use the art or to rebuild it.

- `concepts/c1` to `concepts/c5`: the first five concepts, each with its grid, renders and `notes.md`. c1 is a stone gatehouse, c2 a plank door, c3 a toll booth, c4 a bell with a portcullis and c5 a gatehouse tower. Yett is `c5`.
- `concepts/snib-reference.png`: Snib, for comparison.
- `judges/scores.md`: the scores of the three judges, and why each one picked c5.

The master is c5 with fixes for the flaws the judges found: a canary yellow `y`, so that the canary no longer looks like the key; no Ink pixel between the beak and the head; round outer corners on the battlements; lit left edges on the middle and right battlements; shorter lids, so that the face does not frown; and shade and light inside the arch. It also adds the mint light, as on Snib.

## Edit the art

Run every command from this folder. The tools are Python 3 with the standard library only. `-I` runs Python in isolated mode: files in the current folder and `PYTHON*` environment variables cannot change what runs. Each build script finds this folder from its own path, so a new copy of the repo needs no change.

The tools come from [agentbox](https://github.com/dbabi/agentbox) (Apache-2.0, same owner). `tools/px.py` is agentbox's renderer. `tools/sheet.py` and the three `build.py` scripts are adapted from agentbox's. Each one names its source at the top.

### Grid format

```json
{
  "palette": {".": "transparent", "o": "#2a1f45", "f": "#5fd0c8"},
  "rows": [".oo.", "offo", ".oo."]
}
```

One character is one pixel. Every row must have the same width, and every character must be a palette key.

### Render

```sh
python3 -I tools/px.py master/grid32.json /tmp/agent-gateway-mascot-yett               # .png at 16x (512 px) and .svg
python3 -I tools/px.py master/grid32.json /tmp/agent-gateway-mascot-yett-1x --scale 1  # real size
python3 -I tools/sheet.py /tmp/agent-gateway-mascot-sheet.png master/grid32.json       # contact sheet
```

`--scale` sets the PNG scale. The default is 16. px.py stops with an error such as `row 3 has width 31, want 32` or `row 3: char 'x' not in palette`. To compare grids, give `sheet.py` more than one: it puts each grid in its own column, in the order you name them.

### Change Yett

1. Edit `master/grid32.json`. If the change must show at 16 px, edit `master/grid16.json` too. Keep the same palette in both files: `icons/build.py` stops if they differ.
2. Render it and make a contact sheet, as in [Render](#render). Look at the PNG at 16x and at 1x: the face must still read at 1x.
3. Look at the silhouette on the contact sheet. It must still differ clearly from Snib's box with a padlock, in `concepts/snib-reference.png`.
4. Rebuild every file that comes from the masters. The first two lines remake the review renders of the masters.

   ```sh
   python3 -I tools/px.py master/grid32.json master/grid32
   python3 -I tools/px.py master/grid16.json master/grid16
   python3 -I icons/build.py
   python3 -I poses/build.py
   python3 -I banner-src/build.py
   ```

   This takes about 5 seconds. Each build script prints a line that starts with `ok:` when all its checks pass. It stops with an error when a check fails.

5. Look at the review images: `icons/preview-icons.png`, `icons/preview-avatar.png`, `poses/review/sheet.png` and `banner-src/preview.png`.

Before you edit, know this:

- `poses/build.py` paints each pose at fixed pixel positions. Each edit in the script names the colour that the master must hold under every pixel it paints. If you change a pixel under an edit, such as in the eyes, the mouth, the canary, the arch or the mint light, the script stops with an error such as `sleeping: (21,22) is 's' in the master, the pose expects 'm'. The master changed: move or redraw this change`. Then move or redraw that edit in `poses/build.py`.
- `poses/build.py` also stops on a broken empty border, a new lone pixel, or a new pixel with no Ink outline, unless the pose plans it.
- Do not let Yett grow. It fills 29 × 30 of the 32 grid, and the banner puts it beside the wordmark at 1x. `banner-src/build.py` stops if the art runs off the canvas, overlaps the wordmark, or comes closer than 4 art pixels to an edge.

### Add a pose

In `poses/build.py`, add a line such as `wave = pose("wave", edit(x, y, picture), ...)`. Each line of a picture is a row of the master as it must be, then the same row as the pose paints it. `_` keeps the pixel. Add `line=True` to an edit for 1 px lines with no outline, and `lone_ok=[(x, y), ...]` to the pose for planned lone pixels. Add the pose to `POSES`: the script then renders it, puts it on the review sheet and checks it. Keep the body where it is, so that poses swap in place.

### Drawing rules

- Use only palette colours. Keep the canary's body in Canary `y`, not Gold: a gold canary competes with the gold key.
- Light from the top-left: highlights on the top and left edges, shade on the right and bottom.
- Draw a 1 px Ink outline around the body and every prop. The key hook is a 1 px Deep shade line with no outline. In the poses, the "!", the song arcs, the iron bars, the magnifier handle and the sleep Zs are 1 px lines with no outline.
- No anti-aliasing and no stray pixels. A lone pixel, one that touches no pixel of its own colour, not even at a corner, must be a planned detail, such as a catchlight, a glint, the canary's eye, cheek or beak, the lit corner of a foot or the mint light.
- Keep a 1 px empty border around the 32 grid. `poses/build.py` checks it.
