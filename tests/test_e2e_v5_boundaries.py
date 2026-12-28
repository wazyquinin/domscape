#!/usr/bin/env python3
"""End-to-end tests for DOMScape v5 Honest Boundary upgrades (zero Chrome processes)."""

import base64
import http.server
import json
import math
import os
import struct
import subprocess
import sys
import tempfile
import threading
import zlib

BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "build", "domscape")

PASSED = 0
FAILED = 0


def check(cond, msg):
    global PASSED, FAILED
    if cond:
        PASSED += 1
        print(f"  PASS: {msg}")
    else:
        FAILED += 1
        print(f"  FAIL: {msg}")


def find_system_ttf():
    candidates = [
        "/usr/share/fonts/liberation-sans-fonts/LiberationSans-Regular.ttf",
        "/usr/share/fonts/dejavu-sans-mono-fonts/DejaVuSansMono.ttf",
        "/usr/share/fonts/liberation-mono-fonts/LiberationMono-Regular.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    ]
    for p in candidates:
        if os.path.isfile(p):
            return p
    return None


def ttf_to_woff1(ttf_bytes):
    # Wrap a standard TrueType SFNT into a valid WOFF1 container with zlib-compressed tables.
    sig, num_tables = struct.unpack(">IH", ttf_bytes[:6])
    entries = []
    pos = 12
    for _ in range(num_tables):
        tag, csum, off, length = struct.unpack(">4sIII", ttf_bytes[pos:pos + 16])
        pos += 16
        raw = ttf_bytes[off:off + length]
        comp = zlib.compress(raw, 6)
        use_comp = comp if len(comp) < len(raw) else raw
        entries.append((tag, csum, len(raw), use_comp))
    hdr_sz = 44 + 20 * len(entries)
    out = bytearray(hdr_sz)
    body = bytearray()
    cur_off = hdr_sz
    dir_pos = 44
    for tag, csum, orig_len, payload in entries:
        comp_len = len(payload)
        struct.pack_into(">4sIIII", out, dir_pos, tag, cur_off, comp_len, orig_len, csum)
        dir_pos += 20
        body.extend(payload)
        pad = (4 - (comp_len % 4)) % 4
        body.extend(b"\x00" * pad)
        cur_off += comp_len + pad
    total_len = hdr_sz + len(body)
    struct.pack_into(">4sIIHHIHHIIIII", out, 0, b"wOFF", sig, total_len, len(entries), 0, len(ttf_bytes), 1, 0, 0, 0, 0, 0, 0)
    return bytes(out) + bytes(body)


def make_woff2_brotli():
    # Build a valid WOFF2 font with transformed glyf (255UInt16 instructionLength,
    # composite glyph, overlapSimpleBitmap) and transformed hmtx (flags=0x03 omitted LSBs),
    # compressed with system /usr/bin/brotli.
    def be16(v): return struct.pack(">H", v & 0xFFFF)
    def be32(v): return struct.pack(">I", v & 0xFFFFFFFF)
    def u128(v): return bytes([v]) if v < 128 else bytes([0x80 | ((v >> 7) & 0x7F), v & 0x7F])

    head = bytearray(54)
    head[18:20] = be16(1000)
    hhea = bytearray(36)
    hhea[4:6] = be16(800)
    hhea[6:8] = struct.pack(">h", -200)
    hhea[34:36] = be16(2)
    maxp = bytearray(6)
    maxp[4:6] = be16(3)
    fmt0 = bytearray(262)
    fmt0[2:4] = be16(262)
    fmt0[6 + ord("A")] = 1
    fmt0[6 + ord("B")] = 2
    cmap = be16(0) + be16(1) + be16(1) + be16(0) + be32(12) + bytes(fmt0)
    hmtx = bytes([0x03]) + be16(650) + be16(700)  # omitted proportional & mono LSBs
    s_nc = be16(0) + be16(1) + struct.pack(">h", -1)
    s_np = bytes([3])
    s_fl = bytes([127, 127, 126])
    s_gl = be16(100) + be16(100) + be16(400) + be16(0) + be16(200) + be16(600) + bytes([255, 0]) + bytes([0])
    s_co = be16(0x0102) + be16(1) + bytes([40, 0])
    s_ov = bytes([0x40])
    glyf = (be16(0) + be16(1) + be16(3) + be16(0) +
            be32(len(s_nc)) + be32(len(s_np)) + be32(len(s_fl)) +
            be32(len(s_gl)) + be32(len(s_co)) + be32(0) + be32(0) +
            s_nc + s_np + s_fl + s_gl + s_co + s_ov)
    d = bytearray()
    for idx, tv, orig_l, tx_l, has_tx in [
        (0, 0, len(cmap), 0, False),
        (1, 0, len(head), 0, False),
        (2, 0, len(hhea), 0, False),
        (3, 1, 12, len(hmtx), True),
        (4, 0, len(maxp), 0, False),
        (10, 0, len(glyf) + 32, len(glyf), True),
        (11, 0, 8, 0, True),
    ]:
        d.append((tv << 6) | idx)
        d.extend(u128(orig_l))
        if has_tx:
            d.extend(u128(tx_l))
    sfnt = cmap + bytes(head) + bytes(hhea) + hmtx + bytes(maxp) + glyf
    comp = subprocess.run(["brotli", "-q", "5", "-c"], input=sfnt, capture_output=True, check=True).stdout
    hdr = (b"wOF2" + be32(0x00010000) + be32(48 + len(d) + len(comp)) +
           be16(7) + be16(0) + be32(len(sfnt)) + be32(len(comp)) +
           be16(1) + be16(0) + be32(0) * 5)
    return hdr + bytes(d) + comp


def make_1x1_gif_red():
    # Minimal valid GIF89a 4x4 solid red (index 1) with index 0 transparent? Let's make 4x4 opaque red.
    hdr = b"GIF89a" + struct.pack("<HHBBB", 4, 4, 0x80, 0, 0)
    gct = bytes([0, 0, 0, 255, 0, 0])  # 2 colors: black, red
    img_desc = b"\x2C" + struct.pack("<HHHHB", 0, 0, 4, 4, 0)
    # min code size = 2; clear=4, eoi=5, sixteen '1' pixels (4x4) -> pack bits cleanly
    codes = [4] + [1] * 16 + [5]
    bits = []
    for c in codes:
        for b in range(3):
            bits.append((c >> b) & 1)
    while len(bits) % 8 != 0:
        bits.append(0)
    lzw = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for b in range(8):
            byte |= bits[i + b] << b
        lzw.append(byte)
    return hdr + gct + img_desc + bytes([2, len(lzw)]) + bytes(lzw) + b"\x00\x3B"


def make_flac_lpc_order1():
    sr, bs = 16000, 128
    si = bytearray(34)
    si[0:4] = b"\x00\x80\x00\x80"  # min/max block = 128
    si[10] = (sr >> 12) & 0xFF
    si[11] = (sr >> 4) & 0xFF
    si[12] = (sr & 0x0F) << 4
    si[13] = 15 << 4  # 16 bps, 1 ch
    si[16:18] = b"\x00\x80"  # 128 samples
    header = b"fLaC\x80\x00\x00\x22" + bytes(si)

    # Generate 440 Hz sine wave and encode with LPC order 1: coeff=256, qlp_shift=8 => pred = x[n-1]!
    pcm = [int(0.75 * 32767 * math.sin(2.0 * math.pi * 440.0 * i / sr)) for i in range(bs)]
    bits = []

    def put(val, k):
        for i in range(k - 1, -1, -1):
            bits.append((val >> i) & 1)

    def put_rice(val, k):
        u = (-2 * val - 1) if val < 0 else (2 * val)
        q = u >> k
        r = u & ((1 << k) - 1)
        for _ in range(q):
            bits.append(0)
        bits.append(1)
        if k > 0:
            put(r, k)

    put(0x3FFE, 14)
    put(0, 2)
    put(6, 4)   # get block size from 8-bit field
    put(0, 4)   # sr from STREAMINFO
    put(0, 4)   # 1 ch
    put(0, 3)   # bps from STREAMINFO
    put(0, 1)
    put(0, 8)   # frame 0
    put(bs - 1, 8)
    put(0, 8)   # crc8 placeholder
    put(0, 1)   # zero pad
    put(32, 6)  # LPC order 1 (32 + 0)
    put(0, 1)   # no wasted bits
    put(pcm[0] & 0xFFFF, 16)  # warmup sample 0
    put(11, 4)  # qlp_prec = 12 bits (11 + 1)
    put(8, 5)   # qlp_shift = 8 (signed 5-bit)
    put(256, 12)  # coeff[0] = 256 -> (256 * x[n-1]) >> 8 = x[n-1]
    put(0, 2)   # rice method 0 (4-bit param)
    put(0, 4)   # porder = 0 (1 partition)
    put(10, 4)  # rice k = 10
    for i in range(1, bs):
        put_rice(pcm[i] - pcm[i - 1], 10)
    while len(bits) % 8 != 0:
        bits.append(0)
    frame = bytearray()
    for i in range(0, len(bits), 8):
        b = 0
        for j in range(8):
            b = (b << 1) | bits[i + j]
        frame.append(b)
    return header + bytes(frame)


def make_fmp4_cbcs_wvtt():
    def box(btype, payload):
        return struct.pack(">I", 8 + len(payload)) + btype + payload

    kid = bytes.fromhex("00112233445566778899aabbccddeeff")
    frma = box(b"frma", b"avc1")
    schm = box(b"schm", b"\x00\x00\x00\x00cbcs" + struct.pack(">I", 0x00010000))
    tenc = box(b"tenc", b"\x00\x00\x00\x00\x00\x00\x01\x08" + kid)
    schi = box(b"schi", tenc)
    sinf = box(b"sinf", frma + schm + schi)
    encv = box(b"encv", b"\x00" * 78 + sinf)
    v_stsd = box(b"stsd", b"\x00\x00\x00\x00" + struct.pack(">I", 1) + encv)
    # mdhd version 0 with ISO-639-2 'eng' = ((5)<<10) | ((14)<<5) | (7)
    eng = ((5) << 10) | ((14) << 5) | 7
    mdhd = box(b"mdhd", b"\x00" * 20 + struct.pack(">HH", eng, 0))
    v_trak = box(b"trak", box(b"mdia", mdhd + box(b"minf", box(b"stbl", v_stsd))))
    pr_uuid = bytes.fromhex("9a04f07998404286ab92e65be0885f95")
    pssh = box(b"pssh", b"\x00\x00\x00\x00" + pr_uuid + struct.pack(">I", 0))
    cue = box(b"vttc", box(b"payl", b"HelloWebVTT"))
    s_stsd = box(b"stsd", b"\x00\x00\x00\x00" + struct.pack(">I", 1) + box(b"wvtt", b"\x00" * 8))
    s_hdlr = box(b"hdlr", b"\x00" * 8 + b"text" + b"\x00" * 12)
    ftyp = box(b"ftyp", b"cmfc" + struct.pack(">I", 0) + b"cmfcisom")
    moof = box(b"moof", box(b"traf", box(b"senc", b"\x00\x00\x00\x00\x00\x00\x00\x00")))

    def build(off):
        s_stco = box(b"stco", b"\x00\x00\x00\x00" + struct.pack(">II", 1, off))
        s_stsz = box(b"stsz", b"\x00\x00\x00\x00" + struct.pack(">III", 0, 1, len(cue)))
        s_trak = box(b"trak", s_hdlr + box(b"mdia", box(b"minf", box(b"stbl", s_stsd + s_stco + s_stsz))))
        return ftyp + box(b"moov", pssh + v_trak + s_trak) + moof + box(b"mdat", cue)

    tmp = build(0)
    return build(len(tmp) - len(cue))


def make_ebml_mkv_chapters_enc():
    def el(eid_bytes, payload):
        sz = len(payload)
        assert sz < 127
        return eid_bytes + bytes([0x80 | sz]) + payload

    kid = bytes.fromhex("aabbccddeeff00112233445566778899")
    aes = el(b"\x47\xE7", el(b"\x47\xE8", b"\x01"))
    cenc = el(b"\x50\x35", el(b"\x47\xE2", kid) + aes)
    tracks = el(b"\x16\x54\xAE\x6B", el(b"\xAE", el(b"\x86", b"V_VP9") + el(b"\x6D\x80", el(b"\x62\x40", cenc))))
    chapters = el(b"\x10\x43\xA7\x70", el(b"\x45\xB9", el(b"\xB6", el(b"\x80", el(b"\x85", b"Intro Chapter")))))
    hdr = el(b"\x1A\x45\xDF\xA3", el(b"\x42\x82", b"webm"))
    return hdr + el(b"\x18\x53\x80\x67", tracks + chapters)


def encode_png_rgba(w, h, rgba_bytes):
    raw = bytearray()
    stride = w * 4
    for y in range(h):
        raw.append(0)
        raw.extend(rgba_bytes[y * stride:(y + 1) * stride])
    idat = zlib.compress(bytes(raw), 1)

    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def make_slanted_connected_word_png():
    # Draw connected italic-sheared thin-stroke word "Hi" to trigger Tier-2/3 OCR cleanly.
    font = {
        "H": [0x7F, 0x08, 0x08, 0x08, 0x7F],
        "E": [0x7F, 0x49, 0x49, 0x49, 0x41],
        "L": [0x7F, 0x40, 0x40, 0x40, 0x40],
        "O": [0x3E, 0x41, 0x41, 0x41, 0x3E],
    }
    w, h = 160, 56
    clean = bytearray([255] * (w * h))
    cx = 20
    for ch in "HELLO":
        cols = font[ch]
        for ci, bits in enumerate(cols):
            for ri in range(7):
                if bits & (1 << ri):
                    for sy in range(2):
                        for sx in range(2):
                            py = 18 + ri * 2 + sy
                            px = cx + ci * 2 + sx
                            if 0 <= px < w and 0 <= py < h:
                                clean[py * w + px] = 0
        # Thin ligature bridge at baseline connecting letters into one blob.
        if cx + 12 < w:
            for lx in range(cx + 8, cx + 14):
                clean[(18 + 10) * w + lx] = 0
                clean[(18 + 11) * w + lx] = 0
        cx += 13
    # Apply 14-degree cursive slant shear.
    rgba = bytearray(w * h * 4)
    for y in range(h):
        for x in range(w):
            sx = int(round(x + (y - h * 0.5) * 0.25))
            ink = (0 <= sx < w and clean[y * w + sx] < 128)
            v = 20 if ink else 245
            idx = (y * w + x) * 4
            rgba[idx] = rgba[idx + 1] = rgba[idx + 2] = v
            rgba[idx + 3] = 255
    return encode_png_rgba(w, h, rgba)


def has_domscape_chrome():
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                cmd = f.read().decode("utf-8", "ignore")
            parts = [x for x in cmd.split("\x00") if x]
            if parts and "chrom" in os.path.basename(parts[0]).lower() and "domscape-vis-" in cmd:
                return True
        except Exception:
            pass
    return False


class McpClient:
    def __init__(self):
        self.proc = subprocess.Popen([BIN, "mcp", "--allow-localhost"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self._id = 1
        self.call("initialize", {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "v5", "version": "1"}})

    def call(self, method, params=None):
        rid = self._id
        self._id += 1
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}) + "\n")
        self.proc.stdin.flush()
        return json.loads(self.proc.stdout.readline())

    def tool(self, name, args):
        return self.call("tools/call", {"name": name, "arguments": args}).get("result", {})

    def close(self):
        try:
            self.proc.terminate()
            self.proc.wait(timeout=3)
        except Exception:
            self.proc.kill()


def png_sample_colors(raw):
    if len(raw) < 24 or raw[:8] != b"\x89PNG\r\n\x1a\n":
        return (0, 0, set())
    w, h = struct.unpack(">II", raw[16:24])
    off = 8
    idat = bytearray()
    while off + 8 <= len(raw):
        ln, tag = struct.unpack(">I4s", raw[off:off + 8])
        if tag == b"IDAT":
            idat.extend(raw[off + 8:off + 8 + ln])
        off += 12 + ln
    dec = zlib.decompress(bytes(idat))
    colors = set()
    stride = 1 + w * 4
    for y in range(0, h, 2):
        base = y * stride + 1
        for x in range(0, w, 2):
            i = base + x * 4
            if i + 2 < len(dec):
                colors.add((dec[i], dec[i + 1], dec[i + 2]))
    return (w, h, colors)


def main():
    ttf_path = find_system_ttf()
    assert ttf_path is not None, "Need a system .ttf font for WebFont test"
    ttf_bytes = open(ttf_path, "rb").read()
    woff1_bytes = ttf_to_woff1(ttf_bytes)
    woff2_bytes = make_woff2_brotli()
    ttf_b64 = base64.b64encode(ttf_bytes).decode()
    woff1_b64 = base64.b64encode(woff1_bytes).decode()
    gif_b64 = base64.b64encode(make_1x1_gif_red()).decode()
    flac_lpc = make_flac_lpc_order1()
    fmp4_bytes = make_fmp4_cbcs_wvtt()
    webm_bytes = make_ebml_mkv_chapters_enc()
    cursive_png = make_slanted_connected_word_png()
    font_hits = {"ttf": 0, "woff1": 0, "woff2": 0, "real_woff2": 0, "big": 0}
    font_hits_lock = threading.Lock()
    real_woff2_path = "/usr/share/cockpit/static/fonts/RedHatDisplay-Regular.woff2"
    real_woff2_bytes = open(real_woff2_path, "rb").read() if os.path.isfile(real_woff2_path) else b""
    spa_leak_hits = []

    hls_m3u8 = b"""#EXTM3U
#EXT-X-SESSION-KEY:METHOD=SAMPLE-AES,KEYFORMAT="com.apple.streamingkeydelivery",URI="skd://fairplay"
#EXT-X-KEY:METHOD=AES-128,URI="https://example.invalid/key"
#EXT-X-MEDIA:TYPE=SUBTITLES,LANGUAGE="es",NAME="Spanish",URI="subs_es.vtt"
#EXTINF:10.0,
seg0.ts
"""
    dash_mpd = b"""<?xml version="1.0"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" mediaPresentationDuration="PT1M30.5S">
  <Period>
    <AdaptationSet mimeType="video/mp4">
      <ContentProtection schemeIdUri="urn:mpeg:dash:mp4protection:2011" value="cbcs" cenc:default_KID="00112233-4455-6677-8899-aabbccddeeff"/>
      <ContentProtection schemeIdUri="urn:uuid:69f908af-4816-46ea-910c-cd5d7cb0fe45"/>
      <Representation codecs="avc1.4d401f" width="1280" height="720"/>
    </AdaptationSet>
  </Period>
</MPD>"""

    gate_ts = b'<!doctype html><html><head><title>Check</title><script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script><link rel="alternate" href="/llms-full.txt"></head><body><p>Please wait</p></body></html>'
    gate_dd = b'<!doctype html><html><head><title>Access</title></head><body><iframe src="https://geo.captcha-delivery.com/captcha/"></iframe></body></html>'
    gate_px = b'<!doctype html><html><head><title>Blocked</title></head><body><div id="px-captcha"></div></body></html>'
    gate_hc = b'<!doctype html><html><head><title>Verify</title><script src="https://js.hcaptcha.com/1/api.js"></script></head><body><p>Hold</p></body></html>'

    glsl_html = b"""<!doctype html><html><body><canvas id="gl" width="64" height="64"></canvas><script>
const gl = document.getElementById('gl').getContext('webgl2');
gl.viewport(0, 0, 64, 64);

// 1) Textured + varying + helper-function + const + loop GLSL ES 1.00 shader
const vs = gl.createShader(gl.VERTEX_SHADER);
gl.shaderSource(vs, `
  attribute vec2 aPos;
  attribute vec2 aUv;
  varying vec2 vUv;
  uniform mat4 uMvp;
  void main() {
    vUv = aUv;
    gl_Position = uMvp * vec4(aPos, 0.0, 1.0);
  }
`);
gl.compileShader(vs);
const vsOk = gl.getShaderParameter(vs, gl.COMPILE_STATUS);

const fs = gl.createShader(gl.FRAGMENT_SHADER);
gl.shaderSource(fs, `
  precision mediump float;
  const float HALF = 0.5;
  varying vec2 vUv;
  uniform sampler2D uTex;
  vec3 tint(vec3 c, float k) { return c * k; }
  void main() {
    vec4 t = texture2D(uTex, vUv);
    float acc = 0.0;
    for (int i = 0; i < 2; i++) { acc += HALF; }
    vec3 rgb = tint(t.rgb, acc);
    gl_FragColor = vec4(rgb, 1.0);
  }
`);
gl.compileShader(fs);
const fsOk = gl.getShaderParameter(fs, gl.COMPILE_STATUS);

const prog = gl.createProgram();
gl.attachShader(prog, vs);
gl.attachShader(prog, fs);
gl.linkProgram(prog);
const linkOk = gl.getProgramParameter(prog, gl.LINK_STATUS);
gl.useProgram(prog);

const tex = gl.createTexture();
gl.activeTexture(gl.TEXTURE0);
gl.bindTexture(gl.TEXTURE_2D, tex);
gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.NEAREST);
gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.NEAREST);
gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
// 2x2 texture: (0,0)=green, (1,0)=blue, (0,1)=yellow, (1,1)=red
gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, 2, 2, 0, gl.RGBA, gl.UNSIGNED_BYTE,
  new Uint8Array([0,255,0,255, 0,0,255,255, 255,255,0,255, 255,0,0,255]));
gl.uniform1i(gl.getUniformLocation(prog, 'uTex'), 0);
gl.uniformMatrix4fv(gl.getUniformLocation(prog, 'uMvp'), false, new Float32Array([1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,0,1]));

const posBuf = gl.createBuffer();
gl.bindBuffer(gl.ARRAY_BUFFER, posBuf);
gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1,-1, 1,-1, 1,1, -1,-1, 1,1, -1,1]), gl.STATIC_DRAW);
const posLoc = gl.getAttribLocation(prog, 'aPos');
gl.enableVertexAttribArray(posLoc);
gl.vertexAttribPointer(posLoc, 2, gl.FLOAT, false, 8, 0);

const uvBuf = gl.createBuffer();
gl.bindBuffer(gl.ARRAY_BUFFER, uvBuf);
gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([0,0, 1,0, 1,1, 0,0, 1,1, 0,1]), gl.STATIC_DRAW);
const uvLoc = gl.getAttribLocation(prog, 'aUv');
gl.enableVertexAttribArray(uvLoc);
gl.vertexAttribPointer(uvLoc, 2, gl.FLOAT, false, 8, 0);

gl.clearColor(0,0,0,1); gl.clear(gl.COLOR_BUFFER_BIT);
gl.drawArrays(gl.TRIANGLES, 0, 6);
const pBL = new Uint8Array(4); gl.readPixels(4, 4, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, pBL);
const pTR = new Uint8Array(4); gl.readPixels(60, 60, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, pTR);

// 2) Discard + Scissor + Blend + Cull test
const fsDisc = gl.createShader(gl.FRAGMENT_SHADER);
gl.shaderSource(fsDisc, `
  #version 300 es
  precision mediump float;
  in vec2 vUv;
  out vec4 fragColor;
  void main() {
    if (vUv.x < 0.5) discard;
    fragColor = vec4(0.0, 1.0, 1.0, 0.5);
  }
`);
gl.compileShader(fsDisc);
const vs3 = gl.createShader(gl.VERTEX_SHADER);
gl.shaderSource(vs3, `#version 300 es
  in vec2 aPos; in vec2 aUv; out vec2 vUv;
  void main() { vUv = aUv; gl_Position = vec4(aPos, 0.0, 1.0); }
`);
gl.compileShader(vs3);
const p2 = gl.createProgram();
gl.attachShader(p2, vs3); gl.attachShader(p2, fsDisc); gl.linkProgram(p2); gl.useProgram(p2);
gl.clearColor(0,0,0,1); gl.clear(gl.COLOR_BUFFER_BIT);
gl.enable(gl.BLEND); gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);
gl.drawArrays(gl.TRIANGLES, 0, 6);
const pLeft = new Uint8Array(4); gl.readPixels(8, 32, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, pLeft);
const pRight = new Uint8Array(4); gl.readPixels(56, 32, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, pRight);

// 3) Back-face culling
gl.disable(gl.BLEND);
gl.enable(gl.CULL_FACE); gl.cullFace(gl.BACK);
gl.clearColor(0.2, 0.2, 0.2, 1.0); gl.clear(gl.COLOR_BUFFER_BIT);
// CW winding triangle (should be culled)
gl.bindBuffer(gl.ARRAY_BUFFER, posBuf);
gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-0.8,-0.8, 0.0,0.8, 0.8,-0.8]), gl.STATIC_DRAW);
gl.drawArrays(gl.TRIANGLES, 0, 3);
const pCull = new Uint8Array(4); gl.readPixels(32, 32, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, pCull);
gl.disable(gl.CULL_FACE);

// 4) Compile error reporting + fuel guard
const bad = gl.createShader(gl.FRAGMENT_SHADER);
gl.shaderSource(bad, 'void main() { @@@ broken }');
gl.compileShader(bad);
const badOk = gl.getShaderParameter(bad, gl.COMPILE_STATUS);
const badLog = gl.getShaderInfoLog(bad);

const inf = gl.createShader(gl.FRAGMENT_SHADER);
gl.shaderSource(inf, 'void main() { while (true) {} gl_FragColor = vec4(1.0, 0.0, 0.0, 1.0); }');
gl.compileShader(inf);
const pInf = gl.createProgram(); gl.attachShader(pInf, vs); gl.attachShader(pInf, inf); gl.linkProgram(pInf); gl.useProgram(pInf);
gl.drawArrays(gl.TRIANGLES, 0, 3);

window.__gl_res = { vsOk, fsOk, linkOk, bl: Array.from(pBL).join(','), tr: Array.from(pTR).join(','),
                    left: Array.from(pLeft).join(','), right: Array.from(pRight).join(','),
                    cull: Array.from(pCull).join(','), badOk, badLogLen: badLog.length };
</script></body></html>"""

    font_html = f"""<!doctype html><html><head>
<style>
  @font-face {{ font-family: "RealTTF"; src: url(data:font/ttf;base64,{ttf_b64}); }}
  body {{ margin:0; background:#0f172a; color:#f8fafc; }}
  #card {{ width:360px; height:96px; font-family:RealTTF; font-size:28px;
           border-radius:16px; box-shadow:4px 6px 10px rgba(0,0,0,0.6);
           background:radial-gradient(circle, #38bdf8, #1e3a8a); color:#ffffff; opacity:0.95; }}
</style></head><body>
<div id="card">AVATAR WebFont</div>
<img width="24" height="24" src="data:image/gif;base64,{gif_b64}">
<canvas id="c" width="240" height="60"></canvas>
<script>
const c = document.getElementById('c').getContext('2d');
c.font = '24px fallback-none';
const wFallback = c.measureText('AVATAR iiii').width;
window.__font_res = {{ ready: false }};
(async () => {{
  const ttfB64 = "{ttf_b64}";
  const woffB64 = "{woff1_b64}";
  const b2u = (s) => {{ const bin = atob(s); const u = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i); return u; }};
  const f1 = new FontFace('JsTTF', b2u(ttfB64));
  const f2 = new FontFace('JsWOFF1', b2u(woffB64));
  document.fonts.add(f1); document.fonts.add(f2);
  await document.fonts.ready;
  c.font = '24px JsWOFF1';
  const wWoff = c.measureText('AVATAR iiii').width;
  c.fillStyle = '#00ff00'; c.fillText('WebFont!', 8, 40);
  const px = c.getImageData(0, 0, 240, 60).data;
  let greenPix = 0;
  for (let i = 0; i < px.length; i += 4) if (px[i + 1] > 180) greenPix++;
  window.__font_res = {{
    ready: true, f1: f1.status, f2: f2.status,
    chk: document.fonts.check('24px JsWOFF1'),
    wFallback, wWoff, greenPix, size: document.fonts.size
  }};
}})();
</script></body></html>""".encode()

    fallback_html = font_html.replace(b"font-family:RealTTF;", b"font-family:NoSuchFont;")
    ext_font_html = b"""<!doctype html><html><head><style>
  @font-face { font-family: 'ExtTTF'; src: url('/font.ttf'); }
  @font-face { font-family: 'ExtWOFF1'; src: url('/font.woff1'); }
  @font-face { font-family: 'ExtWOFF2'; src: url('/font.woff2'); }
  body { margin:0; background:#ffffff; color:#000000; }
  #a { font-family: ExtTTF; font-size: 28px; }
  #b { font-family: ExtWOFF1; font-size: 28px; }
  #c { font-family: ExtWOFF2; font-size: 28px; }
</style></head><body><div id="a">HELLO TTF</div><div id="b">WORLD WOFF1</div><div id="c">AB</div></body></html>"""
    ext_font_fallback = b"""<!doctype html><html><head><style>
  body { margin:0; background:#ffffff; color:#000000; }
  #a { font-family: NoFont1; font-size: 28px; }
  #b { font-family: NoFont2; font-size: 28px; }
  #c { font-family: NoFont3; font-size: 28px; }
</style></head><body><div id="a">HELLO TTF</div><div id="b">WORLD WOFF1</div><div id="c">AB</div></body></html>"""
    deep_hc_html = (b"<!doctype html><html><head><title>Verify</title></head><body>" +
                    b'<div class="pad">pad</div>' * 400 +
                    b'<script src="https://js.hcaptcha.com/1/api.js"></script></body></html>')
    spa_html = b'<!doctype html><html><body><div id="app"></div><script>document.getElementById("app").textContent="Hydrated SPA Content for Concurrent Stress Testing 2026";</script></body></html>'
    crawl_pages = {
        "/docs/": b'<!doctype html><html><body><h1>Docs Home</h1><a href="/docs/a">A</a><a href="/docs/b">B</a><a href="/docs/c">C</a></body></html>',
        "/docs/a": b'<!doctype html><html><body><h1>Docs A</h1><p>Page A content for concurrent capture.</p></body></html>',
        "/docs/b": b'<!doctype html><html><body><h1>Docs B</h1><p>Page B content for concurrent capture.</p></body></html>',
        "/docs/c": b'<!doctype html><html><body><h1>Docs C</h1><p>Page C content for concurrent capture.</p></body></html>',
    }

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.path == "/leak":
                with font_hits_lock:
                    spa_leak_hits.append(self.path)
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")
                return
            if self.path == "/real.woff2" and real_woff2_bytes:
                with font_hits_lock:
                    font_hits["real_woff2"] += 1
                self.send_response(200)
                self.send_header("Content-Type", "font/woff2")
                self.send_header("Content-Length", str(len(real_woff2_bytes)))
                self.end_headers()
                self.wfile.write(real_woff2_bytes)
                return
            if self.path == "/big.ttf":
                with font_hits_lock:
                    font_hits["big"] += 1
                big = ttf_bytes + b"\x00" * (5 * 1024 * 1024)
                self.send_response(200)
                self.send_header("Content-Type", "font/ttf")
                self.send_header("Content-Length", str(len(big)))
                self.end_headers()
                try:
                    self.wfile.write(big)
                except (BrokenPipeError, ConnectionResetError):
                    pass
                return
            if self.path == "/r_cross":
                self.send_response(302)
                self.send_header("Location", f"http://localhost:{self.server.server_port}/font.ttf")
                self.end_headers()
                return
            if self.path == "/r_file":
                self.send_response(302)
                self.send_header("Location", "file:///etc/passwd")
                self.end_headers()
                return
            if self.path.startswith("/font.ttf") or self.path in ("/font.woff1", "/font.woff2"):
                base_p = self.path.split("?", 1)[0]
                key = base_p.rsplit(".", 1)[1]
                data = {"ttf": ttf_bytes, "woff1": woff1_bytes, "woff2": woff2_bytes}[key]
                ct = {"ttf": "font/ttf", "woff1": "font/woff", "woff2": "font/woff2"}[key]
                with font_hits_lock:
                    font_hits[key] += 1
                self.send_response(200)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            gate_routes = {
                "/g/ts": (403, gate_ts),
                "/g/dd": (403, gate_dd),
                "/g/px": (403, gate_px),
                "/g/hc": (403, gate_hc),
                "/g/deep_hc": (403, deep_hc_html),
            }
            if self.path in gate_routes:
                code, body = gate_routes[self.path]
                self.send_response(code)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/extfont_policy_edge":
                body = (b"<!doctype html><html><head><style>"
                        b"@font-face { font-family: 'MultiSrc'; src: url('/skip.eot'), url('/font.ttf'); }"
                        b"@font-face { font-family: 'RedirCross'; src: url('/r_cross'); }"
                        b"@font-face { font-family: 'RedirFile'; src: url('/r_file'); }"
                        b"@font-face { font-family: 'DlpSecret'; src: url('/font.ttf?tok=MY_SUPER_SECRET_42'); }"
                        b"@font-face { font-family: 'TooBig'; src: url('/big.ttf'); }"
                        b"body { font-family: MultiSrc; }"
                        b"</style></head><body><p>Edges</p></body></html>")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/extfont_realw2":
                body = (b"<!doctype html><html><head><style>"
                        b"@font-face { font-family: 'RealW2'; src: url('/real.woff2'); }"
                        b"body { margin:0; background:#fff; color:#000; font-family: RealW2; font-size: 28px; }"
                        b"</style></head><body>HELLO WORLD 2026</body></html>")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/extfont_cap":
                rules = "".join(
                    f"@font-face {{ font-family: 'CapF{i}'; src: url('/font.ttf?cap={i}'); }}\n"
                    for i in range(10)
                )
                body = f"<!doctype html><html><head><style>{rules}</style></head><body>Cap</body></html>".encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/spa_leak":
                body = (f"<!doctype html><html><body><div id='app'></div><script>"
                        f"fetch('http://localhost:{self.server.server_port}/leak').catch(()=>{{}});"
                        f"document.getElementById('app').textContent='Hydrated SPA Policy Check Content Long Enough For Extraction 2026';"
                        f"</script></body></html>").encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/extfont_cross":
                body = (f"<!doctype html><html><head><style>"
                        f"@font-face {{ font-family: 'BlockedCross'; src: url('http://localhost:{self.server.server_port}/font.ttf'); }}"
                        f"body {{ font-family: BlockedCross; }}"
                        f"</style></head><body><p>CrossFont</p></body></html>").encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path in crawl_pages:
                body = crawl_pages[self.path]
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path.startswith("/spa/"):
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(spa_html)))
                self.end_headers()
                self.wfile.write(spa_html)
                return
            routes = {
                "/lpc.flac": ("audio/flac", flac_lpc),
                "/fmp4.mp4": ("video/mp4", fmp4_bytes),
                "/enc.webm": ("video/webm", webm_bytes),
                "/stream.m3u8": ("application/vnd.apple.mpegurl", hls_m3u8),
                "/stream.mpd": ("application/dash+xml", dash_mpd),
                "/cursive.png": ("image/png", cursive_png),
                "/glsl": ("text/html; charset=utf-8", glsl_html),
                "/webfont": ("text/html; charset=utf-8", font_html),
                "/fallback": ("text/html; charset=utf-8", fallback_html),
                "/extfont": ("text/html; charset=utf-8", ext_font_html),
                "/extfont_fb": ("text/html; charset=utf-8", ext_font_fallback),
            }
            if self.path in routes:
                ct, body = routes[self.path]
                self.send_response(200)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    base = f"http://127.0.0.1:{port}"
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()

    mcp = McpClient()
    try:
        print("=== 1. Boundary 1: DOM-Attribute Gate Diagnostics & llms-full.txt ===")
        r_ts = mcp.tool("browser_open", {"url": f"{base}/g/ts"})["meta"].get("next_hints", {})
        check(r_ts.get("gate_vendor") == "cloudflare_turnstile" and r_ts.get("llms_txt_url", "").endswith("/llms-full.txt"),
              f"Turnstile detected from <script src> alone + llms-full.txt discovered ({r_ts})")
        r_dd = mcp.tool("browser_open", {"url": f"{base}/g/dd"})["meta"].get("next_hints", {})
        check(r_dd.get("gate_vendor") == "datadome", f"DataDome detected from <iframe src> ({r_dd})")
        r_px = mcp.tool("browser_open", {"url": f"{base}/g/px"})["meta"].get("next_hints", {})
        check(r_px.get("gate_vendor") == "perimeterx", f"PerimeterX detected from <div id> ({r_px})")
        r_hc = mcp.tool("browser_open", {"url": f"{base}/g/hc"})["meta"].get("next_hints", {})
        check(r_hc.get("gate_vendor") == "hcaptcha", f"hCaptcha detected from <script src> ({r_hc})")
        r_dhc = mcp.tool("browser_open", {"url": f"{base}/g/deep_hc"})["meta"].get("next_hints", {})
        check(r_dhc.get("gate_vendor") == "hcaptcha", f"Deep-gate hCaptcha detected after 400 padding <div>s ({r_dhc})")

        print("=== 2. Boundary 2: FLAC LPC, fMP4 cbcs+wvtt, WebM chapters, HLS AES-128, DASH PT ===")
        def get_media_json(path):
            op = mcp.tool("browser_open", {"url": f"{base}{path}"})
            ex = mcp.tool("browser_extract", {"tab_id": op["meta"]["tab_id"], "format": "media", "json": True})["content"][0]["text"]
            body = ex.split("DATA ONLY]\n", 1)[-1].split("\n[/untrusted_web_content]", 1)[0]
            return json.loads(body)

        fl = get_media_json("/lpc.flac")
        check("zcr_freq=" in fl.get("pcm_summary", "") and "rms=" in fl.get("pcm_summary", ""),
              f"Native pure-C++ FLAC LPC order-1 decoded PCM ({fl.get('pcm_summary')})")

        fm = get_media_json("/fmp4.mp4")
        check(fm.get("drm_protected") is True and "PlayReady" in fm.get("drm_systems", []) and
              fm.get("encryption_scheme") == "cbcs" and
              fm.get("metadata", {}).get("OriginalFormat") == "avc1" and
              fm.get("metadata", {}).get("EncryptionKID") == "00112233445566778899aabbccddeeff" and
              fm.get("metadata", {}).get("Language") == "eng" and
              "HelloWebVTT" in fm.get("extracted_text", ""),
              f"fMP4 cbcs/PlayReady/KID/frma/lang/wvtt parsed honestly ({fm.get('metadata')}, txt={fm.get('extracted_text')})")

        wm = get_media_json("/enc.webm")
        check(wm.get("drm_protected") is True and wm.get("encryption_scheme") == "cenc" and
              wm.get("metadata", {}).get("EncryptionKID") == "aabbccddeeff00112233445566778899" and
              "Intro Chapter" in wm.get("extracted_text", ""),
              f"WebM ContentEncKeyID/cenc/ChapString extracted ({wm.get('metadata')}, txt={wm.get('extracted_text')})")

        hl = get_media_json("/stream.m3u8")
        check(hl.get("drm_protected") is True and "FairPlay" in hl.get("drm_systems", []) and
              hl.get("metadata", {}).get("SubtitleLang") == "es" and
              "subs_es.vtt" in hl.get("subtitle_urls", []),
              f"HLS SESSION-KEY/AES-128/subtitle lang extracted ({hl.get('drm_systems')}, {hl.get('metadata')})")

        da = get_media_json("/stream.mpd")
        check(da.get("drm_protected") is True and da.get("encryption_scheme") == "cbcs" and
              "Marlin" in da.get("drm_systems", []) and abs(da.get("duration_sec", 0) - 90.5) < 0.1 and
              "00112233" in da.get("metadata", {}).get("EncryptionKID", ""),
              f"DASH PT1M30.5S/cbcs/Marlin/KID extracted ({da.get('duration_sec')}, {da.get('drm_systems')})")

        print("=== 3. Boundary 3: NativeOcr v3 (slanted connected word, PATH='', honest metadata) ===")
        env_np = dict(os.environ)
        env_np["PATH"] = ""
        oc = subprocess.run([BIN, "cli", "extract", f"{base}/cursive.png", "--format", "media", "--json", "--allow-localhost"],
                            env=env_np, capture_output=True, text=True)
        oj = json.loads(oc.stdout[oc.stdout.find("{"):oc.stdout.rfind("}") + 1]) if "{" in oc.stdout else {}
        check(oj.get("format") == "png" and oj.get("ocr_used") is True and
              oj.get("extracted_text") == "HELLO" and
              float(oj.get("metadata", {}).get("OcrConfidence", "0")) >= 0.70 and
              "OcrMode" in oj.get("metadata", {}),
              f"NativeOcr v3 reads slanted connected 'HELLO' with PATH='' ({oj.get('metadata')}, txt={oj.get('extracted_text')!r})")

        print("=== 4. Boundary 4A: Pure-C++ GLSL ES 1.00/3.00 Bytecode Shader VM ===")
        go = mcp.tool("browser_open", {"url": f"{base}/glsl", "js_mode": "always"})
        gtid = go["meta"]["tab_id"]
        gr = json.loads(mcp.tool("browser_eval", {"tab_id": gtid, "expression": "JSON.stringify(window.__gl_res)"})["content"][0]["text"])
        check(gr["vsOk"] is True and gr["fsOk"] is True and gr["linkOk"] is True and
              gr["bl"] == "0,255,0,255" and gr["tr"] == "255,0,0,255",
              f"GLSL ES 1.00 texture2D+varying+helper+const+loop exact pixels ({gr})")
        check(gr["left"] == "0,0,0,255" and gr["right"] == "0,128,128,191",
              f"GLSL ES 3.00 discard + alpha BLEND exact pixels ({gr['left']} / {gr['right']})")
        check(gr["cull"] == "51,51,51,255", f"WebGL2 CULL_FACE BACK culls CW triangle ({gr['cull']})")
        check(gr["badOk"] is False and gr["badLogLen"] > 0,
              f"Invalid GLSL reports COMPILE_STATUS=false + error log ({gr})")

        print("=== 5. Boundary 4B: Pure-C++ WebFont (TTF/WOFF1) + GIF + Radial Gradient + Box Shadow ===")
        fo = mcp.tool("browser_open", {"url": f"{base}/webfont", "js_mode": "always"})
        ftid = fo["meta"]["tab_id"]
        fr = json.loads(mcp.tool("browser_eval", {"tab_id": ftid, "expression": "JSON.stringify(window.__font_res)"})["content"][0]["text"])
        check(fr["f1"] == "loaded" and fr["f2"] == "loaded" and fr["chk"] is True and
              fr["wWoff"] > 0 and fr["wWoff"] != fr["wFallback"] and fr["greenPix"] >= 15,
              f"Real system TTF + WOFF1 loaded via FontFace/document.fonts & rendered AA canvas pixels ({fr})")

        def grab_png(url):
            op = mcp.tool("browser_open", {"url": url})
            sr = mcp.tool("browser_screenshot", {"tab_id": op["meta"]["tab_id"], "gpu": "native", "width": 400, "height": 200, "return_base64": True})
            for c in sr.get("content", []):
                if c.get("type") == "image":
                    return base64.b64decode(c["data"])
            return b""

        p_wf = grab_png(f"{base}/webfont")
        p_fb = grab_png(f"{base}/fallback")
        ww, wh, cols = png_sample_colors(p_wf)
        check(ww == 400 and wh == 200 and len(cols) >= 25 and p_wf != p_fb,
              f"NativeRenderer renders CSS @font-face TTF + radial-gradient + box-shadow + GIF != fallback ({len(cols)} colors)")

        print("=== 6. External @font-face HTTP Fetching (.ttf/.woff1/.woff2), --fast skip & policy ===")
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as tf:
            tf.write(f"{base}/extfont\n{base}/extfont_fb\n")
            f_urls = tf.name
        try:
            subprocess.run([BIN, "cli", "research", "--urls-file", f_urls, "--fast", "--concurrency", "2", "--allow-localhost"],
                           capture_output=True, text=True, check=True)
        finally:
            os.unlink(f_urls)
        with font_hits_lock:
            hits_fast = dict(font_hits)
        check(hits_fast == {"ttf": 0, "woff1": 0, "woff2": 0, "real_woff2": 0, "big": 0},
              f"--fast bulk research skips external @font-face HTTP fetches ({hits_fast})")

        op_ext = mcp.tool("browser_open", {"url": f"{base}/extfont"})
        etid = op_ext["meta"]["tab_id"]
        sr_ext1 = mcp.tool("browser_screenshot", {"tab_id": etid, "gpu": "native", "width": 400, "height": 200, "return_base64": True})
        sr_ext2 = mcp.tool("browser_screenshot", {"tab_id": etid, "gpu": "native", "width": 400, "height": 200, "return_base64": True})
        p_ext = next((base64.b64decode(c["data"]) for c in sr_ext1.get("content", []) if c.get("type") == "image"), b"")
        p_ext_2 = next((base64.b64decode(c["data"]) for c in sr_ext2.get("content", []) if c.get("type") == "image"), b"")
        p_ext_fb = grab_png(f"{base}/extfont_fb")
        with font_hits_lock:
            hits_ext = dict(font_hits)
        check(hits_ext["ttf"] == 1 and hits_ext["woff1"] == 1 and hits_ext["woff2"] == 1 and
              p_ext == p_ext_2 and p_ext != p_ext_fb,
              f"gpu='native' fetches external /font.ttf, /font.woff1 & Brotli /font.woff2 once per tab and renders != fallback ({hits_ext})")

        # Disallowed cross-origin @font-face host, 302 redirects, DLP secret, oversized font, and kMaxFonts cap.
        mcp_pol = McpClient()
        try:
            mcp_pol.tool("browser_tabs", {"action": "set_policy", "allowed_domains": ["127.0.0.1"], "dlp_secrets": ["MY_SUPER_SECRET_42"]})
            with font_hits_lock:
                before_hits = font_hits["ttf"]
            op_blk = mcp_pol.tool("browser_open", {"url": f"{base}/extfont_cross"})
            btid = op_blk["meta"]["tab_id"]
            mcp_pol.tool("browser_screenshot", {"tab_id": btid, "gpu": "native", "width": 200, "height": 100})
            with font_hits_lock:
                after_hits = font_hits["ttf"]
            check(after_hits == before_hits,
                  f"allowed_domains blocks cross-origin @font-face fetch (before={before_hits}, after={after_hits})")

            op_ed = mcp_pol.tool("browser_open", {"url": f"{base}/extfont_policy_edge"})
            mcp_pol.tool("browser_screenshot", {"tab_id": op_ed["meta"]["tab_id"], "gpu": "native", "width": 200, "height": 100})
            with font_hits_lock:
                edge_ttf_delta = font_hits["ttf"] - after_hits
                big_hits = font_hits["big"]
            check(edge_ttf_delta == 1 and big_hits == 1,
                  f"@font-face multi-url skips .eot & fetches /font.ttf once while blocking 302-cross/302-file/DLP-secret (delta={edge_ttf_delta}, big={big_hits})")

            with font_hits_lock:
                cap_before = font_hits["ttf"]
            op_cap = mcp_pol.tool("browser_open", {"url": f"{base}/extfont_cap"})
            mcp_pol.tool("browser_screenshot", {"tab_id": op_cap["meta"]["tab_id"], "gpu": "native", "width": 200, "height": 100})
            with font_hits_lock:
                cap_delta = font_hits["ttf"] - cap_before
            check(cap_delta == 8, f"@font-face enforces kMaxFonts=8 fetch cap on 10 declared fonts (delta={cap_delta})")

            # Hybrid Pass 2 must enforce session allowed_domains policy on JS fetch().
            with font_hits_lock:
                spa_leak_hits.clear()
            mcp_pol.tool("browser_tabs", {"action": "research", "urls": [f"{base}/spa_leak", f"{base}/spa/0"], "hybrid": True, "concurrency": 2})
            with font_hits_lock:
                leaks = list(spa_leak_hits)
            check(not leaks, f"--hybrid Pass 2 enforces session allowed_domains on JS fetch() (leaks={leaks})")
        finally:
            mcp_pol.close()

        if real_woff2_bytes:
            op_rw = mcp.tool("browser_open", {"url": f"{base}/extfont_realw2"})
            sr_rw = mcp.tool("browser_screenshot", {"tab_id": op_rw["meta"]["tab_id"], "gpu": "native", "width": 360, "height": 80, "return_base64": True})
            raw_rw = next((base64.b64decode(c["data"]) for c in sr_rw.get("content", []) if c.get("type") == "image"), b"")
            rw_w, rw_h, _ = png_sample_colors(raw_rw)
            off = 8; idat = bytearray()
            while off + 8 <= len(raw_rw):
                ln, tag = struct.unpack(">I4s", raw_rw[off:off + 8])
                if tag == b"IDAT": idat.extend(raw_rw[off + 8:off + 8 + ln])
                off += 12 + ln
            dec_rw = zlib.decompress(bytes(idat)) if idat else b""
            aa_px = 0
            for y in range(rw_h):
                b = y * (1 + rw_w * 4) + 1
                for x in range(rw_w):
                    r = dec_rw[b + x * 4]
                    if 128 <= r < 245: aa_px += 1
            check(rw_w == 360 and rw_h == 160 and aa_px >= 100,
                  f"Real system RedHatDisplay-Regular.woff2 renders antialiased glyphs via HTTP @font-face (w={rw_w}, h={rw_h}, aa_px={aa_px})")

        print("=== 7. Concurrent --hybrid & capture_markdown Stress Check ===")
        with tempfile.TemporaryDirectory() as td:
            ufile = os.path.join(td, "spa.txt")
            out_j = os.path.join(td, "res.jsonl")
            out_md = os.path.join(td, "site.md")
            bc_dir = os.path.join(td, "qbc")
            with open(ufile, "w") as f:
                for i in range(16):
                    f.write(f"{base}/spa/{i}\n")
            rr = subprocess.run([BIN, "cli", "research", "--urls-file", ufile, "--hybrid", "--concurrency", "8",
                                 "--output", out_j, "--bytecode-cache-dir", bc_dir, "--allow-localhost"],
                                capture_output=True, text=True)
            lines = open(out_j).read().splitlines() if os.path.isfile(out_j) else []
            ok_spa = sum(1 for ln in lines if "Hydrated SPA Content" in ln)
            leftovers = [n for n in os.listdir(bc_dir) if ".tmp." in n] if os.path.isdir(bc_dir) else []
            check(rr.returncode == 0 and ok_spa == 16 and not leftovers,
                  f"Concurrent --hybrid (16 SPAs, c=8, shared .qbc dir) succeeded 16/16 with 0 temp leftovers (rc={rr.returncode})")
            cr = subprocess.run([BIN, "cli", "capture", f"{base}/docs/", "--output", out_md,
                                 "--max-pages", "4", "--max-depth", "2", "--concurrency", "4",
                                 "--js-mode", "always", "--allow-localhost"],
                                capture_output=True, text=True)
            md_txt = open(out_md).read() if os.path.isfile(out_md) else ""
            check(cr.returncode == 0 and "Docs A" in md_txt and "Docs B" in md_txt and "Docs C" in md_txt,
                  f"Concurrent capture_markdown (4 pages, c=4, js=always) captured all pages cleanly (rc={cr.returncode})")

        check(not has_domscape_chrome(), "ZERO Chrome worker processes spawned across v5 E2E suite")
    finally:
        mcp.close()
        srv.shutdown()

    print(f"\nV5 Boundaries E2E Results: {PASSED} passed, {FAILED} failed")
    sys.exit(0 if FAILED == 0 else 1)


if __name__ == "__main__":
    main()
