#!/usr/bin/env python3
"""End-to-end tests for DOMScape v4 boundary upgrades (zero Chrome processes)."""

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


def encode_png_rgba(w, h, rgba_bytes):
    raw = bytearray()
    stride = w * 4
    for y in range(h):
        raw.append(0)
        raw.extend(rgba_bytes[y * stride:(y + 1) * stride])
    idat = zlib.compress(bytes(raw), 1)

    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def png_dims_and_color_count(raw):
    if len(raw) < 24 or raw[:8] != b"\x89PNG\r\n\x1a\n":
        return (0, 0, 0)
    w, h = struct.unpack(">II", raw[16:24])
    off = 8
    idat = bytearray()
    while off + 8 <= len(raw):
        ln, tag = struct.unpack(">I4s", raw[off:off + 8])
        data = raw[off + 8:off + 8 + ln]
        if tag == b"IDAT":
            idat.extend(data)
        off += 12 + ln
    dec = zlib.decompress(bytes(idat))
    colors = set()
    stride = 1 + w * 4
    for y in range(0, h, 4):
        base = y * stride + 1
        for x in range(0, w, 4):
            i = base + x * 4
            if i + 2 < len(dec):
                colors.add((dec[i], dec[i + 1], dec[i + 2]))
    return (w, h, len(colors))


def make_shadowed_skewed_png():
    font = {
        "2": [0x42, 0x61, 0x51, 0x49, 0x46],
        "0": [0x3E, 0x51, 0x49, 0x45, 0x3E],
        "6": [0x3C, 0x4A, 0x49, 0x49, 0x30],
        "V": [0x1F, 0x20, 0x40, 0x20, 0x1F],
        "4": [0x18, 0x14, 0x12, 0x7F, 0x10],
        " ": [0x00, 0x00, 0x00, 0x00, 0x00],
    }
    w, h = 200, 72
    clean = bytearray([255] * (w * h))
    text = "V4 2026"
    cx = 30
    for ch in text:
        cols = font[ch]
        for ci, bits in enumerate(cols):
            for ri in range(7):
                if bits & (1 << ri):
                    for sy in range(2):
                        for sx in range(2):
                            py = 26 + ri * 2 + sy
                            px = cx + ci * 2 + sx
                            if 0 <= px < w and 0 <= py < h:
                                clean[py * w + px] = 0
        cx += 12
    rad = math.radians(5.0)
    ca, sa = math.cos(rad), math.sin(rad)
    ox, oy = w * 0.5, h * 0.5
    rgba = bytearray(w * h * 4)
    for y in range(h):
        for x in range(w):
            dx, dy = x - ox, y - oy
            sx = int(round(ca * dx + sa * dy + ox))
            sy = int(round(-sa * dx + ca * dy + oy))
            ink = (0 <= sx < w and 0 <= sy < h and clean[sy * w + sx] < 128)
            bg = 95 + (145 * x) // w
            noise = ((x * 31 + y * 13) & 15) - 8
            val = max(0, bg - 125 + noise) if ink else max(0, min(255, bg + noise))
            idx = (y * w + x) * 4
            rgba[idx] = rgba[idx + 1] = rgba[idx + 2] = val
            rgba[idx + 3] = 255
    return encode_png_rgba(w, h, rgba)


def make_drm_cenc_mp4():
    def box(btype, payload):
        return struct.pack(">I", 8 + len(payload)) + btype + payload

    schm = box(b"schm", b"\x00\x00\x00\x00cenc" + struct.pack(">I", 0x00010000))
    sinf = box(b"sinf", schm)
    encv = box(b"encv", b"\x00" * 78 + sinf)
    v_stsd = box(b"stsd", b"\x00\x00\x00\x00" + struct.pack(">I", 1) + encv)
    v_trak = box(b"trak", box(b"mdia", box(b"minf", box(b"stbl", v_stsd))))
    wv_uuid = bytes.fromhex("edef8ba979d64acea3c827dcd51d21ed")
    pssh = box(b"pssh", b"\x00\x00\x00\x00" + wv_uuid + struct.pack(">I", 0))
    sub = struct.pack(">H", 8) + b"ClearSub"
    s_stsd = box(b"stsd", b"\x00\x00\x00\x00" + struct.pack(">I", 1) + box(b"tx3g", b"\x00" * 8))
    s_hdlr = box(b"hdlr", b"\x00" * 8 + b"sbtl" + b"\x00" * 12)
    ftyp = box(b"ftyp", b"isom" + struct.pack(">I", 0) + b"isommp42")

    def build(off):
        s_stco = box(b"stco", b"\x00\x00\x00\x00" + struct.pack(">II", 1, off))
        s_stsz = box(b"stsz", b"\x00\x00\x00\x00" + struct.pack(">III", 0, 1, len(sub)))
        s_trak = box(b"trak", s_hdlr + box(b"mdia", box(b"minf", box(b"stbl", s_stsd + s_stco + s_stsz))))
        return ftyp + box(b"moov", pssh + v_trak + s_trak) + box(b"mdat", sub)

    tmp = build(0)
    return build(len(tmp) - len(sub))


def make_flac_verbatim():
    sr, bs = 16000, 256
    si = bytearray(34)
    si[0:4] = b"\x01\x00\x01\x00"
    si[10] = (sr >> 12) & 0xFF
    si[11] = (sr >> 4) & 0xFF
    si[12] = ((sr & 0x0F) << 4)
    si[13] = (15 << 4)
    si[16:18] = b"\x01\x00"
    header = b"fLaC\x80\x00\x00\x22" + bytes(si)
    bits = []

    def put(val, k):
        for i in range(k - 1, -1, -1):
            bits.append((val >> i) & 1)

    put(0x3FFE, 14)
    put(0, 2)
    put(8, 4)   # 256 samples
    put(0, 4)   # sr from STREAMINFO
    put(0, 4)   # 1 channel
    put(0, 3)   # bps from STREAMINFO
    put(0, 1)
    put(0, 8)   # frame 0
    put(0, 8)   # crc8 placeholder
    put(0, 1)   # zero pad
    put(1, 6)   # VERBATIM
    put(0, 1)   # no wasted bits
    for i in range(bs):
        s = int(0.8 * 32767 * math.sin(2.0 * math.pi * 440.0 * i / sr))
        put(s & 0xFFFF, 16)
    while len(bits) % 8 != 0:
        bits.append(0)
    frame = bytearray()
    for i in range(0, len(bits), 8):
        b = 0
        for j in range(8):
            b = (b << 1) | bits[i + j]
        frame.append(b)
    return header + bytes(frame)


def make_wasm_simd_bytes():
    def i32le(x):
        return list(struct.pack("<i", x))

    body = [0x00, 0xFD, 0x0C] + i32le(10) + i32le(20) + i32le(30) + i32le(40)
    body += [0xFD, 0x0C] + i32le(1) + i32le(2) + i32le(3) + i32le(4)
    body += [0xFD, 0xAE, 0x01, 0xFD, 0x1B, 0x02, 0x0B]
    exp_name = b"simd_sum"
    exp_sec = bytes([1, len(exp_name)]) + exp_name + b"\x00\x00"
    code_sec = bytes([1, len(body)]) + bytes(body)
    return (
        b"\x00asm\x01\x00\x00\x00"
        + b"\x01\x05\x01\x60\x00\x01\x7F"
        + b"\x03\x02\x01\x00"
        + bytes([0x07, len(exp_sec)]) + exp_sec
        + bytes([0x0A, len(code_sec)]) + code_sec
    )


def has_domscape_chrome():
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                cmd = f.read().decode("utf-8", "ignore")
            parts = [x for x in cmd.split("\x00") if x]
            if not parts:
                continue
            if "chrom" in os.path.basename(parts[0]).lower() and "domscape-vis-" in cmd:
                return True
        except Exception:
            pass
    return False


class McpClient:
    def __init__(self, extra_args=None):
        args = [BIN, "mcp", "--allow-localhost"] + (extra_args or [])
        self.proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self._id = 1
        self.call("initialize", {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "v4", "version": "1"}})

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


def main():
    dot_rgba = bytes([255, 190, 0, 255] * (16 * 16))
    dot_b64 = base64.b64encode(encode_png_rgba(16, 16, dot_rgba)).decode()
    ocr_png = make_shadowed_skewed_png()
    drm_mp4 = make_drm_cenc_mp4()
    flac_bytes = make_flac_verbatim()
    wasm_arr = list(make_wasm_simd_bytes())

    rich_html = f"""<!doctype html><html><head><title>V4 Raster</title>
<style>
  body {{ background:#0f172a; color:#f8fafc; margin:0; }}
  #hero {{ width:320px; height:90px; border-radius:18px; box-shadow:0 4px 12px rgba(0,0,0,0.45);
           background:linear-gradient(90deg, #ff0000, #0000ff); color:#ffffff; }}
</style></head><body>
<div id="hero">DOMScape v4 Visual</div>
<svg width="90" height="90" viewBox="0 0 90 90"><rect width="90" height="90" rx="12" fill="#1e293b"/><circle cx="45" cy="45" r="26" fill="#22c55e"/></svg>
<img width="32" height="32" src="data:image/png;base64,{dot_b64}">
<canvas id="c2" width="120" height="60"></canvas>
<canvas id="gl3" width="64" height="64"></canvas>
<button id="go">Run</button>
<script>
const c = document.getElementById('c2').getContext('2d');
const gr = c.createLinearGradient(0,0,120,0); gr.addColorStop(0,'#ff0000'); gr.addColorStop(1,'#00ff00');
c.fillStyle = gr; c.fillRect(0,0,120,60);
c.strokeStyle = '#ffffff'; c.beginPath(); c.moveTo(0,50); c.bezierCurveTo(40,0,80,60,120,10); c.stroke();
const gl = document.getElementById('gl3').getContext('webgl2');
gl.viewport(0,0,64,64); gl.clearColor(0,0,0,1); gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);
gl.enable(gl.DEPTH_TEST);
const uMvp = gl.getUniformLocation(null, 'uMvp');
const uCol = gl.getUniformLocation(null, 'uColor');
gl.uniformMatrix4fv(uMvp, false, new Float32Array([1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,0,1]));
const buf = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, buf); gl.enableVertexAttribArray(0);
gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-0.8,-0.8,0.5, 0.8,-0.8,0.5, 0,0.8,0.5]), gl.STATIC_DRAW);
gl.vertexAttribPointer(0,3,gl.FLOAT,false,12,0); gl.uniform4f(uCol,0,0,1,1); gl.drawArrays(gl.TRIANGLES,0,3);
gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-0.8,-0.8,-0.5, 0.8,-0.8,-0.5, 0,0.8,-0.5]), gl.STATIC_DRAW);
gl.vertexAttribPointer(0,3,gl.FLOAT,false,12,0); gl.uniform4f(uCol,1,0,0,1); gl.drawArrays(gl.TRIANGLES,0,3);
const p = new Uint8Array(4); gl.readPixels(32,32,1,1,gl.RGBA,gl.UNSIGNED_BYTE,p);
window.__gl3_center = Array.from(p).join(',');
</script></body></html>""".encode()

    mod_js = (
        "export function v4ModuleResult() { return 'esm-bc-ok'; }\n"
        "// " + ("padding-" * 40) + "\n"
        "window.__mod_ok = v4ModuleResult();\n"
    ).encode()

    mega_html = f"""<!doctype html><html><body>
<div id="ed" contenteditable="true">Hi </div><div id="s">Styled</div>
<script type="module" src="/v4mod.mjs"></script>
<script>
const ed = document.getElementById('ed');
ed.focus(); document.execCommand('insertText', false, 'V4Edit');
const sh = new CSSStyleSheet(); sh.replaceSync('#s {{ color: #ff0000; }}');
document.adoptedStyleSheets = [sh];
const col = getComputedStyle(document.getElementById('s')).color;
window.__v4 = {{ ready: false }};
(async () => {{
  await ed.animate([{{opacity:0}},{{opacity:1}}], 50).finished;
  const lk = await navigator.locks.request('lock-v4', () => 99);
  const root = await navigator.storage.getDirectory();
  const fh = await root.getFileHandle('v4.txt', {{create:true}});
  const w = await fh.createWritable(); await w.write('opfs-ok'); await w.close();
  const opfs = await (await fh.getFile()).text();
  let eme = '';
  try {{ await navigator.requestMediaKeySystemAccess('com.widevine.alpha', []); }}
  catch (e) {{ eme = e.name || String(e); }}
  const wm = await WebAssembly.instantiate(new Uint8Array({json.dumps(wasm_arr)}));
  window.__v4 = {{ ready:true, ed:ed.textContent, col, lk, opfs, eme, simd: wm.instance.exports.simd_sum() }};
}})();
</script></body></html>""".encode()

    turnstile_html = b"""<!doctype html><html><head><title>Just a moment...</title></head>
<body><script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>
<p>Verify you are human</p></body></html>"""

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.path.startswith("/turnstile"):
                self.send_response(403)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(turnstile_html)))
                self.end_headers()
                self.wfile.write(turnstile_html)
                return
            if self.path == "/rate":
                self.send_response(429)
                self.send_header("Retry-After", "15")
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", "12")
                self.end_headers()
                self.wfile.write(b"Rate Limited")
                return
            routes = {
                "/rich": ("text/html; charset=utf-8", rich_html),
                "/ocr.png": ("image/png", ocr_png),
                "/drm.mp4": ("video/mp4", drm_mp4),
                "/tone.flac": ("audio/flac", flac_bytes),
                "/mega": ("text/html; charset=utf-8", mega_html),
                "/v4mod.mjs": ("application/javascript", mod_js),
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

    tmpdir = tempfile.mkdtemp(prefix="domscape_v4_")
    bc_dir = os.path.join(tmpdir, "bc")
    mcp = McpClient(["--bytecode-cache-dir", bc_dir])
    try:
        print("=== 1. CLI auth check (zero secret leak) ===")
        ap_path = os.path.join(tmpdir, "auth.json")
        with open(ap_path, "w") as f:
            json.dump({"origins": {"api.figma.com": {"headers": {"X-Figma-Token": "${DS_V4_TEST_FIG}"}}}}, f)
        env_miss = dict(os.environ)
        env_miss.pop("DS_V4_TEST_FIG", None)
        r_miss = subprocess.run([BIN, "auth", "check", ap_path, "--json"], env=env_miss, capture_output=True, text=True)
        check(r_miss.returncode == 1 and "DS_V4_TEST_FIG" in r_miss.stdout, "domscape auth check exits 1 when env var missing")
        env_ok = dict(os.environ)
        env_ok["DS_V4_TEST_FIG"] = "SUPER_SECRET_FIGMA_987"
        r_ok = subprocess.run([BIN, "auth", "check", ap_path, "--json"], env=env_ok, capture_output=True, text=True)
        check(r_ok.returncode == 0 and "SUPER_SECRET_FIGMA_987" not in r_ok.stdout, "domscape auth check exits 0 and never leaks secret")

        print("=== 2. Honest Gate Diagnostics ===")
        ts = mcp.tool("browser_open", {"url": f"{base}/turnstile?__cf_chl_rt_tk=1"})
        tnh = ts["meta"].get("next_hints", {})
        check(tnh.get("gate_vendor") == "cloudflare_turnstile", f"Turnstile gate_vendor reported honestly ({tnh})")
        rl = mcp.tool("browser_open", {"url": f"{base}/rate"})
        rnh = rl["meta"].get("next_hints", {})
        check(rnh.get("retry_after_sec") == 15, f"429 Retry-After 15s reported honestly ({rnh})")

        print("=== 3. Software Rasterizer v2 (CSS gradients/shadows/SVG/data-img/WebGL2 3D) ===")
        rop = mcp.tool("browser_open", {"url": f"{base}/rich", "js_mode": "always"})
        rtid = rop["meta"]["tab_id"]
        glpx = mcp.tool("browser_eval", {"tab_id": rtid, "expression": "window.__gl3_center"})["content"][0]["text"]
        check(glpx == "255,0,0,255", f"WebGL2 3D DEPTH_TEST occludes far blue triangle ({glpx})")
        sr = mcp.tool("browser_screenshot", {"tab_id": rtid, "gpu": "native", "width": 640, "height": 480, "return_base64": True})
        b64 = ""
        for c in sr.get("content", []):
            if c.get("type") == "image":
                b64 = c.get("data", "")
        raw_png = base64.b64decode(b64) if b64 else b""
        w, h, ncols = png_dims_and_color_count(raw_png)
        check(sr["meta"].get("gpu_selected") == "native" and w == 640 and h == 480 and ncols >= 20,
              f"NativeRenderer v2 PNG 640x480 with rich palette ({ncols} sampled RGB colors)")

        print("=== 4. NativeOcr v2 (PATH=''), DRM CENC MP4, and Native FLAC ===")
        env_nopath = dict(os.environ)
        env_nopath["PATH"] = ""
        ro = subprocess.run([BIN, "cli", "extract", f"{base}/ocr.png", "--format", "media", "--allow-localhost"],
                            env=env_nopath, capture_output=True, text=True)
        check(ro.returncode == 0 and "native_ocr" in ro.stdout and ("2026" in ro.stdout or "026" in ro.stdout),
              f"NativeOcr v2 recognizes shadowed/skewed PNG with PATH='' ({ro.stdout.splitlines()[-2] if len(ro.stdout.splitlines()) >= 2 else ''})")

        dm_op = mcp.tool("browser_open", {"url": f"{base}/drm.mp4"})
        dm_ex = mcp.tool("browser_extract", {"tab_id": dm_op["meta"]["tab_id"], "format": "media", "json": True})["content"][0]["text"]
        dm_body = dm_ex.split("DATA ONLY]\n", 1)[-1].split("\n[/untrusted_web_content]", 1)[0]
        dm_obj = json.loads(dm_body)
        check(dm_obj.get("drm_protected") is True and "Widevine" in dm_obj.get("drm_systems", []) and
              dm_obj.get("encryption_scheme") == "cenc" and "ClearSub" in dm_obj.get("extracted_text", ""),
              "DRM CENC MP4 detected honestly (Widevine/cenc) while preserving ClearSub")

        fl_op = mcp.tool("browser_open", {"url": f"{base}/tone.flac"})
        fl_ex = mcp.tool("browser_extract", {"tab_id": fl_op["meta"]["tab_id"], "format": "media"})["content"][0]["text"]
        check("zcr_freq=" in fl_ex and "rms=" in fl_ex, f"Native pure-C++ FLAC decoded PCM summary ({fl_ex[:120]})")

        print("=== 5. Wasm 0xFD SIMD, Mega-App APIs, and ES Module .qbc Cache ===")
        mop = mcp.tool("browser_open", {"url": f"{base}/mega", "js_mode": "always"})
        mtid = mop["meta"]["tab_id"]
        mv = mcp.tool("browser_eval", {"tab_id": mtid, "expression": "JSON.stringify(window.__v4)"})["content"][0]["text"]
        check('"simd":33' in mv and '"opfs":"opfs-ok"' in mv and '"lk":99' in mv and
              '"eme":"NotSupportedError"' in mv and "V4Edit" in mv and
              ("255, 0, 0" in mv or "#ff0000" in mv or "255,0,0" in mv),
              f"Wasm SIMD + Mega-App APIs verified ({mv})")
        mod_ok = mcp.tool("browser_eval", {"tab_id": mtid, "expression": "window.__mod_ok"})["content"][0]["text"]
        qbc_files = [f for f in os.listdir(bc_dir) if f.startswith("mod_") and f.endswith(".qbc")] if os.path.isdir(bc_dir) else []
        check(mod_ok == "esm-bc-ok" and len(qbc_files) >= 1,
              f"ES module ran and wrote mod_*.qbc cache ({qbc_files})")

        check(not has_domscape_chrome(), "ZERO Chrome worker processes spawned across v4 E2E suite")
    finally:
        mcp.close()
        srv.shutdown()

    print(f"\nV4 Boundaries E2E Results: {PASSED} passed, {FAILED} failed")
    sys.exit(0 if FAILED == 0 else 1)


if __name__ == "__main__":
    main()
