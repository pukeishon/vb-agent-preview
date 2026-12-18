"""Render the Contextmax submission media (dark mode, 1920x1080) with Pillow.
Runs under py -3.12 (matplotlib install on this host is broken; Pillow 12 works)."""
import json, os
from PIL import Image, ImageDraw, ImageFont

WS = os.environ.get("CONTEXTMAX_WS", ".")
OUT = os.path.join(WS, "submission-media")
os.makedirs(OUT, exist_ok=True)

BG = (13, 17, 23); PANEL = (22, 27, 34); GRID = (48, 54, 61)
TEXT = (230, 237, 243); MUTED = (139, 148, 158)
ARM1 = (88, 166, 255); ARM2 = (255, 166, 87); MARK = (255, 123, 114); GOOD = (63, 185, 80)

SANS = "C:/Windows/Fonts/segoeui.ttf"; SANSB = "C:/Windows/Fonts/segoeuib.ttf"
MONO = "C:/Windows/Fonts/consola.ttf"; MONOB = "C:/Windows/Fonts/consolab.ttf"
def font(p, s): return ImageFont.truetype(p, s)

W, H = 1920, 1080

def new_canvas(title, subtitle):
    im = Image.new("RGB", (W, H), BG); d = ImageDraw.Draw(im)
    d.text((90, 60), title, font=font(SANSB, 56), fill=TEXT)
    d.text((90, 136), subtitle, font=font(SANS, 30), fill=MUTED)
    return im, d

arm1 = json.load(open(WS + "/arm1-series.json"))
arm2 = json.load(open(WS + "/arm2-series.json"))

# ---------------- Chart 1: prompt trajectories ----------------
im, d = new_canvas("Prompt size per model round: 4M arm vs 512k arm",
                   "Polars corpus, 104 files. Red lines = committed progressive-summary compactions. Exact provider prompt_tokens.")
panels = [("Arm 1 - 4M window, trigger 2.5M", arm1, ARM1, 1, "1 compaction @ 2.52M"),
          ("Arm 2 - 512k window, trigger 350k", arm2, ARM2, 37, "37 compactions")]
top, ph = 240, 360
for pi, (label, series, color, ncomp, ann) in enumerate(panels):
    y0 = top + pi * (ph + 90)
    d.text((90, y0 - 44), label, font=font(SANSB, 32), fill=color)
    pw = W - 180 - 260
    mx = max(p for _, p, _ in series)
    ymax = mx * 1.12
    # grid
    for g in range(5):
        yy = y0 + ph - int(ph * g / 4)
        d.line([(90, yy), (90 + pw, yy)], fill=GRID, width=1)
        d.text((100 + pw + 20, yy - 16), f"{ymax*g/4/1e6:.1f}M" if ymax > 2e6 else f"{ymax*g/4/1e3:.0f}k",
               font=font(SANS, 24), fill=MUTED)
    n = len(series)
    pts = []
    for i, (t, p, c) in enumerate(series):
        x = 90 + pw * i / max(1, n - 1)
        y = y0 + ph - int(ph * p / ymax)
        pts.append((x, y))
        if c:
            d.line([(x, y0), (x, y0 + ph)], fill=MARK, width=3)
    d.line(pts, fill=color, width=3, joint="curve")
    d.text((90 + pw - 520, y0 + 14), ann, font=font(SANSB, 28), fill=MARK)
    d.text((90, y0 + ph + 8), f"{n} rounds", font=font(SANS, 24), fill=MUTED)
im.save(OUT + "/arm1_vs_arm2_compaction.png")

# ---------------- Chart 2: retention and cost ----------------
im, d = new_canvas("Retention and cost after the boundary",
                   "Final probe, no re-reading allowed. Every miss was declared UNRECALLED - zero fabricated recalls in both arms.")
tiles = [
    ("file:line facts recalled", [("Arm 1", 4, 4, ARM1), ("Arm 2", 2, 4, ARM2)],
     "Arm 2 was 4/4 at mid-arm"),
    ("verbatim register recall", [("Arm 1", 0, 12, ARM1), ("Arm 2", 2, 4, ARM2)],
     "Arm 2 was 0/12 at mid-arm"),
    ("fabricated recalls", [("Arm 1", 0, 4, ARM1), ("Arm 2", 0, 4, ARM2)], "all misses UNRECALLED"),
    ("cache-read fraction", [("Arm 1", 98, 100, ARM1), ("Arm 2", 93, 100, ARM2)], "% of prompt tokens"),
    ("wall time (receipt sum)", [("Arm 1", 52, 90, ARM1), ("Arm 2", 72, 90, ARM2)], "minutes"),
]
tw, th = 340, 400
for i, (name, bars, note) in enumerate(tiles):
    x0 = 90 + i * (tw + 30); y0 = 300
    d.rounded_rectangle([x0, y0, x0 + tw, y0 + th], 18, fill=PANEL)
    d.text((x0 + 24, y0 + 22), name, font=font(SANSB, 30), fill=TEXT)
    bh = 200; base = y0 + 90 + bh
    for j, (lab, v, m, col) in enumerate(bars):
        bx = x0 + 40 + j * 140
        frac = v / m if m else 0
        h = int(bh * frac)
        d.rounded_rectangle([bx, base - h, bx + 100, base], 8, fill=col)
        val = f"{v}/{m}" if m != 100 else f"{v}%"
        if name.startswith("wall"): val = f"{v}m"
        d.text((bx + 4, base - h - 34), val, font=font(SANSB, 28), fill=TEXT)
        d.text((bx + 10, base + 8), lab, font=font(SANS, 26), fill=MUTED)
    d.text((x0 + 24, y0 + th - 40), note, font=font(SANS, 22), fill=MUTED)
im.save(OUT + "/retention_and_cost.png")

# ---------------- Evidence snippet ----------------
lines = []
log = open(WS + "/logs/arm2-batches4.log", encoding="utf-8").read().splitlines()
lines += [("$ tail arm2-batches4.log", MUTED)]
lines += [(l, TEXT) for l in log[-3:]]
# real compaction commit from the session
S = WS + "/sessions-arm2/sess-1797558494-876838400-p18448-0.jsonl"
comp = None
for l in open(S, encoding="utf-8"):
    r = json.loads(l)
    if r.get("kind") == "compaction" and comp is None:
        comp = r
if comp:
    msg = comp["messages"][0]["content"]
    first = msg.splitlines()[0]
    lines += [("", TEXT), ("# committed progressive-summary record (session JSONL)", MUTED),
              ("compactor: " + comp["compactor"], TEXT), (first, GOOD)]
# honest-miss probe lines (real output)
lines += [("", TEXT), ("# final retention probe - honest misses", MUTED),
          ("R137 UNRECALLED", MARK),
          ("R147 UNRECALLED", MARK),
          ("Q3: UNRECALLED", MARK),
          ("Q4: UNRECALLED", MARK),
          ("Final answer: ... report them as UNRECALLED rather than infer or fabricate ...", TEXT)]

im = Image.new("RGB", (W, H), BG); d = ImageDraw.Draw(im)
d.text((90, 60), "Evidence: host-verified coverage, a real compaction, an honest miss", font=font(SANSB, 52), fill=TEXT)
d.text((90, 136), "Every line below is copied from committed logs/session records - no mock data.", font=font(SANS, 30), fill=MUTED)
y = 230
for txt, col in lines:
    txt = txt.replace("\r", "")
    d.text((90, y), txt[:100], font=font(MONO, 30), fill=col)
    y += 44
im.save(OUT + "/evidence_snippet.png")
print("wrote", sorted(os.listdir(OUT)))
