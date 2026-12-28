#!/usr/bin/env python3
"""Generate augmented cursive/italic word-strip dataset (DSDATA1) for tools/train_dsocr01.cpp.

Uses real host cursive/italic fonts and strictly excludes held-out evaluation words.
"""

import argparse
import os
import random
import struct
import numpy as np
from PIL import Image, ImageDraw, ImageFilter, ImageFont

VOCAB = b"\x00 abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.,'-:;$%/+=()!?#@&\"*"
ALLOWED_CHARS = set(chr(b) for b in VOCAB[1:])

TRAIN_FONTS = [
    "/usr/share/fonts/urw-base35/Z003-MediumItalic.otf",
    "/usr/share/fonts/google-crosextra-caladea-fonts/Caladea-Italic.ttf",
    "/usr/share/fonts/google-carlito-fonts/Carlito-Italic.ttf",
    "/usr/share/fonts/stix-fonts/STIXTwoText-Italic.otf",
    "/usr/share/fonts/adwaita-sans-fonts/AdwaitaSans-Italic.ttf",
]

# Strictly held-out words: NEVER generated in training (checked case-insensitively).
HELD_OUT_WORDS = [
    "zephyr", "quartz", "symphony", "whisper", "blossom", "meadow", "harbor", "journal",
    "voyage", "eclipse", "lantern", "cinnamon", "velocity", "quantum", "harmony", "horizon",
    "invoice", "balloon", "committee", "running", "letters", "freedom", "crystal", "mystery",
    "emerald", "sapphire", "orchard", "compass", "cascade", "solstice", "wander", "velvet",
    "crimson", "feather", "lanterns", "melody", "breeze", "glacier", "thunder", "willow",
    "autumn", "winter", "spring", "summer", "January", "October", "Monday", "Friday",
    "Signature", "Approved", "Receipt", "Balance", "Shipping", "Account", "Quantum", "Browser",
    "48291", "2026", "73905", "9182", "54016", "12.50", "89.99", "don't", "it's", "o'clock",
]
HELD_OUT_LC = {w.lower() for w in HELD_OUT_WORDS}
HELD_OUT_SUBSTR_LC = {"12.50", "89.99", "48291", "73905", "54016"}

COMMON_WORDS = [
    "the", "and", "for", "that", "this", "with", "from", "have", "were", "their", "would",
    "about", "which", "there", "other", "could", "after", "first", "never", "these", "think",
    "where", "being", "every", "great", "might", "shall", "still", "those", "while", "world",
    "again", "below", "house", "place", "right", "small", "sound", "study", "water", "write",
    "hello", "quick", "brown", "jumps", "over", "lazy", "dogs", "paper", "notes", "letter",
    "order", "total", "price", "value", "check", "email", "phone", "state", "north", "south",
    "east", "west", "river", "ocean", "mount", "cloud", "storm", "light", "night", "today",
    "magic", "dream", "story", "music", "dance", "smile", "happy", "peace", "heart", "sweet",
    "green", "white", "black", "amber", "silver", "golden", "bronze", "purple", "orange", "yellow",
    "apple", "berry", "mango", "lemon", "peach", "olive", "maple", "cedar", "birch", "aspen",
    "panel", "table", "chair", "clock", "frame", "glass", "stone", "brick", "steel", "brass",
    "power", "speed", "force", "spark", "flame", "frost", "shade", "shine", "clear", "clean",
    "build", "craft", "paint", "learn", "teach", "share", "trust", "guard", "drive", "climb",
    "bridge", "castle", "garden", "forest", "desert", "island", "valley", "planet", "galaxy", "comet",
    "stream", "window", "market", "office", "street", "avenue", "circle", "square", "signal", "sensor",
    "render", "shader", "vector", "matrix", "tensor", "binary", "kernel", "socket", "packet", "server",
    "client", "module", "script", "parser", "engine", "layout", "canvas", "bitmap", "glyphs", "cursor",
    "memory", "buffer", "thread", "stream", "cipher", "digest", "signed", "verify", "secure", "policy",
    "report", "memo", "agenda", "draft", "review", "update", "record", "status", "detail", "summary",
    "coffee", "butter", "cheese", "pepper", "garlic", "ginger", "honey", "sugar", "flour", "bread",
    "puzzle", "rhythm", "oxygen", "syntax", "widget", "frozen", "liquid", "hollow", "gentle", "silent",
    "bright", "strong", "smooth", "narrow", "simple", "double", "triple", "purple", "violet", "indigo",
    "book", "page", "line", "word", "text", "font", "size", "bold", "italic", "curve", "stroke", "loop",
    "jazz", "quiz", "boxer", "fixed", "proxy", "exact", "extra", "jumbo", "woven", "zesty", "vexed",
    "subtotal", "amount", "cost", "rate", "due", "paid", "tax", "sum", "fee", "item", "unit", "qty",
]

LOWER = "abcdefghijklmnopqrstuvwxyz"
UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
DIGITS = "0123456789"
PUNCT = ".,'-"
EXT_SYMS = ":;$%/+=()!?#@&\"*"
ALL_SYMS = PUNCT + EXT_SYMS
SPLIT_CHARS = str.maketrans({c: " " for c in ALL_SYMS})

VAL_SYMBOLS = [
    "Subtotal: $45.80", "Amount: $9.95", "Price: $120.00", "Tax: $3.42", "Due: $67.15",
    "25% off!", "(urgent)", "a+b=c", "2025/09/14", "#40912?", "user@host.org",
    'note: "ok"', "R&D * 2", "end; next", "10/20 = 50%", "Sum: $19.99",
]


def _is_clean_train_text(txt: str) -> bool:
    if not txt or len(txt) > 22:
        return False
    tl = txt.lower()
    if tl in HELD_OUT_LC or not all(c in ALLOWED_CHARS for c in txt):
        return False
    if any(sub in tl for sub in HELD_OUT_SUBSTR_LC):
        return False
    for tok in tl.translate(SPLIT_CHARS).split():
        if tok in HELD_OUT_LC:
            return False
    return True


def sample_text(rng: random.Random) -> str:
    while True:
        r = rng.random()
        if r < 0.22:
            # Random lowercase / mixed pronounceable-ish string for uniform character coverage
            n = rng.randint(2, 9)
            if rng.random() < 0.45:
                txt = "".join(rng.choice(LOWER) for _ in range(n))
            else:
                cons = "bcdfghjklmnpqrstvwxyz"
                vows = "aeiou"
                s = []
                while len("".join(s)) < n:
                    s.append(rng.choice(cons))
                    s.append(rng.choice(vows))
                    if rng.random() < 0.35:
                        s.append(rng.choice(cons))
                txt = "".join(s)[:n]
            if rng.random() < 0.25:
                txt = txt.capitalize()
            elif rng.random() < 0.08:
                txt = txt.upper()
        elif r < 0.45:
            txt = rng.choice(COMMON_WORDS)
            m = rng.random()
            if m < 0.28:
                txt = txt.capitalize()
            elif m < 0.35:
                txt = txt.upper()
            elif m < 0.46 and len(txt) <= 5:
                w2 = rng.choice(COMMON_WORDS)
                if len(w2) <= 5:
                    txt = txt + " " + w2
        elif r < 0.58:
            # Numbers / currency / decimals / dates
            kind = rng.random()
            if kind < 0.30:
                txt = "".join(rng.choice(DIGITS) for _ in range(rng.randint(2, 6)))
            elif kind < 0.58:
                txt = f"{rng.randint(0, 999)}.{rng.randint(0, 99):02d}"
            elif kind < 0.78:
                txt = f"${rng.randint(0, 999)}.{rng.randint(0, 99):02d}"
            else:
                txt = f"{rng.randint(1, 99)}-{rng.randint(10, 99)}"
        elif r < 0.80:
            # Invoice & document symbol templates (explicitly covering all 16 new symbols)
            kind = rng.randint(0, 14)
            w1 = rng.choice(COMMON_WORDS)
            if rng.random() < 0.6:
                w1 = w1.capitalize()
            w2 = rng.choice(COMMON_WORDS)
            d1 = rng.randint(1, 999)
            d2 = rng.randint(0, 99)
            if kind in (0, 1, 2):
                txt = f"{w1}: ${d1}.{d2:02d}"
            elif kind == 3:
                txt = f"{w1}; {w2}"
            elif kind == 4:
                txt = f"{rng.randint(1, 100)}%"
            elif kind == 5:
                txt = f"{rng.randint(1, 31)}/{rng.randint(1, 12)}/{rng.randint(20, 30)}"
            elif kind == 6:
                a, b = rng.randint(1, 99), rng.randint(1, 99)
                txt = f"{a}+{b}={a + b}"
            elif kind == 7:
                txt = f"({w1})"
            elif kind == 8:
                txt = f"{w1}{rng.choice(['!', '?'])}"
            elif kind == 9:
                txt = f"#{rng.randint(10, 99999)}"
            elif kind == 10:
                txt = f"{w1.lower()[:5]}@{w2.lower()[:5]}.{rng.choice(['io', 'co', 'org'])}"
            elif kind == 11:
                txt = f"{w1}&{w2}"
            elif kind == 12:
                txt = f'"{w1}"'
            elif kind == 13:
                txt = f"{w1}*{rng.randint(1, 9)}"
            else:
                # Dense random symbol pair/triple mix for uniform coverage
                s1 = rng.choice(EXT_SYMS)
                s2 = rng.choice(EXT_SYMS)
                txt = f"{s1}{rng.choice(DIGITS)}{s2}{w1[:4]}"
        elif r < 0.90:
            # Mixed alphanumeric or punctuation/symbol injection
            n = rng.randint(3, 8)
            pool = LOWER + UPPER + DIGITS
            txt = "".join(rng.choice(pool) for _ in range(n))
            if rng.random() < 0.60 and len(txt) >= 3:
                pos = rng.randint(0, len(txt) - 1)
                p = rng.choice(ALL_SYMS)
                txt = txt[:pos] + p + txt[pos + 1:]
        else:
            # Uppercase / double-letter emphasis / trailing symbol
            if rng.random() < 0.40:
                n = rng.randint(2, 7)
                txt = "".join(rng.choice(UPPER) for _ in range(n))
            elif rng.random() < 0.70:
                base = "".join(rng.choice(LOWER) for _ in range(rng.randint(2, 6)))
                dbl = rng.choice("elotnsmpfrc")
                pos = rng.randint(0, len(base))
                txt = base[:pos] + dbl + dbl + base[pos:]
            else:
                txt = rng.choice(COMMON_WORDS) + rng.choice([".", ",", "'s", ":", ";", "!", "?", "*", "%"])
        if _is_clean_train_text(txt):
            return txt


def _apply_paper_grain(arr: np.ndarray, rng: random.Random) -> np.ndarray:
    h0, w0 = arr.shape
    np_rng = np.random.default_rng(rng.randint(0, 10**9))
    # Subtle horizontal + vertical paper fiber grain
    h_fib = np_rng.normal(0.0, rng.uniform(1.5, 4.5), (h0, 1)).astype(np.float32)
    v_fib = np_rng.normal(0.0, rng.uniform(0.8, 2.8), (1, w0)).astype(np.float32)
    fine = np_rng.normal(0.0, rng.uniform(1.0, 3.8), (h0, w0)).astype(np.float32)
    return arr + h_fib + v_fib + fine


def _apply_tremor_and_nib(arr: np.ndarray, rng: random.Random, strong: bool = False) -> np.ndarray:
    h0, w0 = arr.shape
    np_rng = np.random.default_rng(rng.randint(0, 10**9))
    # 1) Hand tremor / high-freq jitter displacement field
    amp = rng.uniform(0.6, 1.8) if strong else rng.uniform(0.3, 1.1)
    dx_walk = np.cumsum(np_rng.normal(0.0, 0.25, w0)).astype(np.float32)
    dx_walk = (dx_walk - dx_walk.mean()) * (amp * 0.45 / max(1e-3, dx_walk.std()))
    dy_walk = np.cumsum(np_rng.normal(0.0, 0.25, w0)).astype(np.float32)
    dy_walk = (dy_walk - dy_walk.mean()) * (amp * 0.55 / max(1e-3, dy_walk.std()))
    xs = np.arange(w0, dtype=np.float32)
    ys = np.arange(h0, dtype=np.float32)
    hf_x = (amp * 0.45) * np.sin(ys[:, None] * rng.uniform(0.45, 0.95) + rng.uniform(0, 6.28))
    hf_y = (amp * 0.45) * np.sin(xs[None, :] * rng.uniform(0.35, 0.85) + rng.uniform(0, 6.28))
    sx = np.clip(xs[None, :] - dx_walk[None, :] - hf_x, 0.0, float(w0 - 1))
    sy = np.clip(ys[:, None] - dy_walk[None, :] - hf_y, 0.0, float(h0 - 1))
    x0 = np.floor(sx).astype(np.int32)
    y0 = np.floor(sy).astype(np.int32)
    x1 = np.minimum(x0 + 1, w0 - 1)
    y1 = np.minimum(y0 + 1, h0 - 1)
    wx = sx - x0
    wy = sy - y0
    out = (
        arr[y0, x0] * (1.0 - wx) * (1.0 - wy)
        + arr[y0, x1] * wx * (1.0 - wy)
        + arr[y1, x0] * (1.0 - wx) * wy
        + arr[y1, x1] * wx * wy
    )
    # 2) Variable nib / pen-pressure modulation along horizontal strokes
    pil_u8 = Image.fromarray(np.clip(out, 0, 255).astype(np.uint8), mode="L")
    thick = np.array(pil_u8.filter(ImageFilter.MinFilter(3)), dtype=np.float32)
    thin = np.array(pil_u8.filter(ImageFilter.MaxFilter(3)), dtype=np.float32)
    press = 0.5 + 0.5 * np.sin(xs[None, :] * rng.uniform(0.08, 0.25) + rng.uniform(0, 6.28))
    blend = np.where(press > 0.55, (press - 0.55) / 0.45, 0.0)
    t_blend = np.where(press < 0.35, (0.35 - press) / 0.35, 0.0) * (0.65 if strong else 0.40)
    out = out * (1.0 - blend * 0.65 - t_blend) + thick * (blend * 0.65) + thin * t_blend
    # Occasional dry-ink pressure fade patches
    if strong and rng.random() < 0.55:
        fade_wave = 0.72 + 0.28 * np.sin(xs[None, :] * rng.uniform(0.04, 0.14) + rng.uniform(0, 6.28))
        out = 250.0 - (250.0 - out) * fade_wave
    return out


def _render_freehand_pen_strip(text: str, font_path: str, rng: random.Random) -> np.ndarray:
    """Procedural freehand pen-stroke synthesis with per-char wobble, nib stamping, tremor & connectors."""
    fsize = rng.randint(24, 40)
    font = ImageFont.truetype(font_path, fsize)
    est_w = max(64, int(len(text) * fsize * 1.15) + 56)
    est_h = max(60, int(fsize * 2.5) + 28)
    im = Image.new("L", (est_w, est_h), 255)
    dr = ImageDraw.Draw(im)

    x = 18.0
    y_base = 14.0
    prev_end = None
    track = rng.uniform(-1.5, 0.9)
    nib_angle = rng.uniform(0.25, 0.85)
    for ch in text:
        if ch == " ":
            x += max(6.0, fsize * rng.uniform(0.24, 0.38))
            prev_end = None
            continue
        dy = rng.uniform(-1.6, 1.6)
        dx = rng.uniform(-0.8, 0.8)
        ang = rng.uniform(-6.5, 6.5)
        cw = max(16, int(fsize * 1.5) + 12)
        ch_h = max(24, int(fsize * 1.9) + 12)
        cim = Image.new("L", (cw, ch_h), 255)
        cdr = ImageDraw.Draw(cim)
        ink_c = rng.randint(5, 55)
        cdr.text((6, 4), ch, fill=ink_c, font=font)
        # Rotate slightly for natural handwriting angle jitter
        cim = cim.rotate(ang, resample=Image.BILINEAR, fillcolor=255)
        # Re-ink sampled skeleton/stroke pixels using variable elliptical nib brush with tremor
        carr = np.array(cim, dtype=np.uint8)
        ys, xs = np.where(carr < 200)
        if len(xs) > 0:
            # Stamp sub-sampled points along the glyph ink to give authentic hand-drawn wobble & nib thickness
            step = 1 if len(xs) < 600 else 2
            nib_rx = rng.uniform(0.55, 1.45)
            nib_ry = max(0.5, nib_rx * (0.55 + 0.45 * abs(nib_angle)))
            for idx in range(0, len(xs), step):
                px = x + dx + float(xs[idx]) - 6.0 + rng.uniform(-0.45, 0.45)
                py = y_base + dy + float(ys[idx]) - 4.0 + rng.uniform(-0.45, 0.45)
                v = int(min(220, max(0, int(carr[ys[idx], xs[idx]]) + rng.randint(-12, 18))))
                rx_i = nib_rx * rng.uniform(0.8, 1.25)
                ry_i = nib_ry * rng.uniform(0.8, 1.25)
                dr.ellipse([px - rx_i, py - ry_i, px + rx_i, py + ry_i], fill=v)
            gx0 = x + dx + float(xs.min()) - 6.0
            gx1 = x + dx + float(xs.max()) - 6.0
            gy_mid = y_base + dy + float(np.percentile(ys, 78)) - 4.0
            if prev_end is not None and ch.islower() and rng.random() < 0.48:
                px0, py0 = prev_end
                if 0.0 <= gx0 - px0 <= fsize * 0.42:
                    mx = 0.5 * (px0 + gx0)
                    my = 0.5 * (py0 + gy_mid) + rng.uniform(-1.5, 2.2)
                    dr.line([(px0, py0), (mx, my), (gx0 + 1.0, gy_mid)],
                            fill=rng.randint(25, 85), width=max(1, fsize // 22))
            prev_end = (gx1 - 1.0, gy_mid) if ch.islower() else None
        adv = font.getlength(ch)
        x += max(2.5, adv + track + rng.uniform(-0.7, 0.8))

    arr = np.array(im, dtype=np.float32)
    arr = _apply_tremor_and_nib(arr, rng, strong=True)
    arr = _apply_paper_grain(arr, rng)
    return arr


def render_word_strip(text: str, font_path: str, input_h: int, rng: random.Random,
                      cursive_heavy: bool = False, freehand: bool = False) -> np.ndarray:
    if freehand:
        arr = _render_freehand_pen_strip(text, font_path, rng)
    else:
        fsize = rng.randint(22, 42)
        font = ImageFont.truetype(font_path, fsize)
        tight_track = rng.random() < (0.65 if cursive_heavy else 0.45)
        est_w = max(56, int(len(text) * fsize * 1.15) + 48)
        est_h = max(48, int(fsize * 2.4) + 24)
        im = Image.new("L", (est_w, est_h), 255)
        dr = ImageDraw.Draw(im)

        is_z003 = "Z003" in font_path
        x = 16.0
        y_base = 12
        prev_box = None
        if tight_track:
            track = rng.uniform(-1.8, 0.3) if is_z003 else rng.uniform(-1.3, 0.6)
            connect_prob = 0.35 if cursive_heavy else 0.20
            draw_conn = rng.random() < connect_prob
            for ch in text:
                if ch == " ":
                    x += max(5.0, fsize * rng.uniform(0.22, 0.34))
                    prev_box = None
                    continue
                y_jit = rng.uniform(-0.8, 0.8) if cursive_heavy else rng.uniform(-0.4, 0.4)
                bb = dr.textbbox((x, y_base + y_jit), ch, font=font)
                dr.text((x, y_base + y_jit), ch, fill=rng.randint(0, 40), font=font)
                if draw_conn and prev_box is not None and ch.islower():
                    x0 = prev_box[2] - 1
                    x1 = bb[0] + 1
                    yc = int(min(prev_box[3], bb[3]) - rng.uniform(2, max(3, fsize * 0.14)))
                    if x1 - x0 <= fsize * 0.4:
                        dr.line([(x0, yc + 1), (x1, yc)], fill=rng.randint(20, 70), width=max(1, fsize // 22))
                prev_box = bb if ch.islower() else None
                adv = font.getlength(ch)
                x += max(2.0, adv + track)
        else:
            dr.text((16, y_base), text, fill=rng.randint(0, 35), font=font)

        arr = np.array(im, dtype=np.float32)

    # Random horizontal shear (slant variation)
    shear = rng.uniform(-0.22, 0.22) if cursive_heavy else rng.uniform(-0.14, 0.14)
    if abs(shear) > 0.02:
        h0, w0 = arr.shape
        extra = int(abs(shear) * h0) + 4
        img_s = Image.fromarray(np.clip(arr, 0, 255).astype(np.uint8), mode="L")
        shifted = img_s.transform(
            (w0 + extra, h0),
            Image.AFFINE,
            (1.0, shear, -max(0.0, shear * h0 * 0.5) - (extra * 0.25 if shear < 0 else 0.0), 0.0, 1.0, 0.0),
            resample=Image.BILINEAR,
            fillcolor=255,
        )
        arr = np.array(shifted, dtype=np.float32)

    # Random sine baseline warp
    if rng.random() < (0.65 if cursive_heavy else 0.45):
        h0, w0 = arr.shape
        amp = rng.uniform(0.4, 2.0)
        freq = rng.uniform(0.02, 0.07)
        phase = rng.uniform(0.0, 6.283)
        xs = np.arange(w0, dtype=np.float32)
        dy = amp * np.sin(xs * freq + phase)
        ys = np.arange(h0, dtype=np.float32)[:, None] - dy[None, :]
        y0 = np.clip(np.floor(ys).astype(np.int32), 0, h0 - 1)
        y1 = np.clip(y0 + 1, 0, h0 - 1)
        wy = ys - np.floor(ys)
        ix = np.arange(w0, dtype=np.int32)[None, :]
        arr = arr[y0, ix] * (1.0 - wy) + arr[y1, ix] * wy

    # Tremor/jitter + variable nib augmentation on a subset of font-rendered strips
    if not freehand and rng.random() < 0.30:
        arr = _apply_tremor_and_nib(arr, rng, strong=False)

    # Thickness variation (slight min/max filter at render res)
    tv = rng.random()
    if tv < 0.20:
        pil_t = Image.fromarray(np.clip(arr, 0, 255).astype(np.uint8), mode="L").filter(ImageFilter.MinFilter(3))
        arr = 0.5 * arr + 0.5 * np.array(pil_t, dtype=np.float32)
    elif tv < 0.32:
        pil_t = Image.fromarray(np.clip(arr, 0, 255).astype(np.uint8), mode="L").filter(ImageFilter.MaxFilter(3))
        arr = 0.65 * arr + 0.35 * np.array(pil_t, dtype=np.float32)

    # Crop tightly around ink matching NativeOcr::run_crnn_model band detection (1-3px vert pad, 2-18px horiz pad)
    ink_mask = arr < 230
    ys, xs = np.where(ink_mask)
    if len(ys) < 4:
        return np.zeros((input_h, 16), dtype=np.uint8)
    vy0 = max(0, int(ys.min()) - rng.randint(1, 3))
    vy1 = min(arr.shape[0], int(ys.max()) + rng.randint(2, 4))
    pad_l = rng.randint(2, 18)
    pad_r = rng.randint(2, 18)
    vx0 = max(0, int(xs.min()) - pad_l)
    vx1 = min(arr.shape[1], int(xs.max()) + pad_r)
    crop = arr[vy0:vy1, vx0:vx1]

    # Subtle blur before resize
    if rng.random() < 0.35:
        crop = np.array(
            Image.fromarray(np.clip(crop, 0, 255).astype(np.uint8), mode="L").filter(
                ImageFilter.GaussianBlur(radius=rng.uniform(0.25, 0.7))
            ),
            dtype=np.float32,
        )

    # Shadow gradient + paper grain + Gaussian noise (in pixel space 0..255)
    ch, cw = crop.shape
    if rng.random() < 0.55:
        g0 = rng.uniform(195.0, 255.0)
        g1 = rng.uniform(155.0, 255.0)
        ramp = np.linspace(g0, g1, cw, dtype=np.float32)[None, :] / 255.0
        crop = crop * ramp
    if not freehand and rng.random() < 0.30:
        crop = _apply_paper_grain(crop, rng)
    if rng.random() < 0.45:
        sigma = rng.uniform(2.0, 12.0)
        crop = crop + np.random.default_rng(rng.randint(0, 10**9)).normal(0.0, sigma, crop.shape).astype(np.float32)

    # Contrast fade (simulates faint low-contrast cursive ink!)
    if rng.random() < 0.15:
        fade = rng.uniform(0.35, 0.70)
        bg = rng.uniform(215.0, 250.0)
        crop = bg - (bg - crop) * fade

    crop = np.clip(crop, 0.0, 255.0).astype(np.uint8)
    # Resize to exact height input_h preserving aspect ratio (up to 320px for longer invoice lines)
    tw = max(12, min(320, int(round(cw * input_h / max(1, ch)))))
    min_w = max(tw, (len(text) * 2 + 2) * 2)
    if min_w > tw:
        tw = min(340, min_w)
    resized = Image.fromarray(crop, mode="L").resize((tw, input_h), Image.BILINEAR)
    ink = 255 - np.array(resized, dtype=np.uint8)
    return ink


def write_dataset(path: str, input_h: int, items):
    with open(path, "wb") as f:
        f.write(b"DSDATA1\x00")
        f.write(struct.pack("<III", input_h, len(VOCAB), len(items)))
        f.write(VOCAB)
        for text, ink in items:
            h, w = ink.shape
            tb = text.encode("ascii")
            f.write(struct.pack("<HHH", w, h, len(tb)))
            f.write(tb)
            f.write(ink.tobytes())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--train-out", required=True)
    ap.add_argument("--val-out", required=True)
    ap.add_argument("--n-train", type=int, default=32000)
    ap.add_argument("--n-val", type=int, default=600)
    ap.add_argument("--ih", type=int, default=24)
    ap.add_argument("--seed", type=int, default=2026)
    args = ap.parse_args()

    rng = random.Random(args.seed)
    # Oversample Z003-MediumItalic.otf (36%) so calligraphic cursive excels, while keeping all 5 fonts strong
    font_weights = [0.36, 0.16, 0.16, 0.16, 0.16]
    train_items = []
    for i in range(args.n_train):
        txt = sample_text(rng)
        fp = rng.choices(TRAIN_FONTS, weights=font_weights, k=1)[0]
        is_freehand = (rng.random() < 0.18)
        ink = render_word_strip(
            txt, fp, args.ih, rng,
            cursive_heavy=("Z003" in fp or rng.random() < 0.30),
            freehand=is_freehand,
        )
        train_items.append((txt, ink))
        if (i + 1) % 5000 == 0:
            print(f"generated {i + 1}/{args.n_train} train samples...")

    val_items = []
    val_rng = random.Random(args.seed + 9999)
    # Validation: 75% held-out Z003 cursive words + 25% held-out invoice/symbol strips (incl. freehand)
    n_sym = args.n_val // 4
    n_word = args.n_val - n_sym
    for i in range(n_word):
        txt = HELD_OUT_WORDS[i % len(HELD_OUT_WORDS)]
        ink = render_word_strip(txt, TRAIN_FONTS[0], args.ih, val_rng, cursive_heavy=True, freehand=False)
        val_items.append((txt, ink))
    for i in range(n_sym):
        txt = VAL_SYMBOLS[i % len(VAL_SYMBOLS)]
        fp = TRAIN_FONTS[i % len(TRAIN_FONTS)]
        ink = render_word_strip(txt, fp, args.ih, val_rng, cursive_heavy=True, freehand=(i % 3 == 0))
        val_items.append((txt, ink))

    os.makedirs(os.path.dirname(os.path.abspath(args.train_out)), exist_ok=True)
    write_dataset(args.train_out, args.ih, train_items)
    write_dataset(args.val_out, args.ih, val_items)
    print(f"Saved train={len(train_items)} ({os.path.getsize(args.train_out)} B) val={len(val_items)} ({os.path.getsize(args.val_out)} B) vocab={len(VOCAB)}")


if __name__ == "__main__":
    main()
