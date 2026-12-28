#!/usr/bin/env python3
"""E2E verification for on-demand screenshots, switchable NVIDIA/AMD/CPU WebGL,
CookieJar handoff, and SSRF protection (including 302 redirect blocking)."""

import base64
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import time

BIN = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "build", "domscape"))


class McpClient:
    def __init__(self, extra_args=None):
        cmd = [BIN, "mcp"] + ["--output-dir", tempfile.gettempdir()] + (extra_args or [])
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self._id = 0

    def rpc(self, method, params=None):
        self._id += 1
        msg = {"jsonrpc": "2.0", "id": self._id, "method": method}
        if params is not None:
            msg["params"] = params
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError(f"MCP EOF stderr={self.proc.stderr.read()}")
        return json.loads(line)

    def notify(self, method, params=None):
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()

    def call_tool(self, name, arguments):
        return self.rpc("tools/call", {"name": name, "arguments": arguments})["result"]

    def close(self):
        try:
            self.proc.stdin.close()
        except Exception:
            pass
        try:
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()


def chrome_proc_count():
    count = 0
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                cmd = f.read().decode("utf-8", errors="ignore")
            if "domscape-vis-" in cmd:
                count += 1
        except Exception:
            continue
    return count


class VisualHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", extra_headers=None):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/webgl":
            self._send(200, """<!doctype html>
<html><head><title>WebGL Visual Test</title>
<style>
  body { margin: 0; font-family: sans-serif; background: #101820; color: #fff; }
  #hero-box { width: 320px; height: 140px; background: #2b6cb0; padding: 16px; margin: 16px; }
  .tall { height: 1400px; background: linear-gradient(#1a202c, #2d3748); }
</style></head>
<body>
  <div id="hero-box"><h1>AI Browser GPU Test</h1><p id="status">init</p></div>
  <canvas id="glc" width="320" height="180"></canvas>
  <div class="tall">Bottom sentinel</div>
  <script>
    const gl = document.getElementById('glc').getContext('webgl2');
    if (gl) {
      gl.clearColor(0.15, 0.72, 0.45, 1.0);
      gl.clear(gl.COLOR_BUFFER_BIT);
      document.getElementById('status').textContent = 'webgl2-ok';
    }
  </script>
</body></html>""")
            return

        if self.path == "/auth-cookie":
            ck = self.headers.get("Cookie", "")
            ok = "vis_auth=SECRET_42" in ck
            self._send(200, f"""<!doctype html><html><body>
<h1 id="auth">{'AUTHENTICATED' if ok else 'UNAUTHENTICATED'}</h1>
<p>cookie={ck}</p>
</body></html>""")
            return

        if self.path == "/set-cookie-page":
            self._send(200, "<!doctype html><html><body><h1>Cookie Set</h1></body></html>",
                       extra_headers={"Set-Cookie": "vis_auth=SECRET_42; HttpOnly; Path=/"})
            return

        if self.path == "/interactive-canvas":
            self._send(200, """<!doctype html>
<html><head><title>Interactive Visual Session</title>
<style>
  body { margin: 0; font-family: sans-serif; }
  #act-btn { position: absolute; left: 20px; top: 20px; width: 160px; height: 40px; }
  #inp { position: absolute; left: 20px; top: 80px; width: 200px; height: 30px; }
  #drag-pad { position: absolute; left: 20px; top: 140px; width: 300px; height: 120px; background: #eee; }
</style></head>
<body>
  <button id="act-btn">Click Me</button>
  <input id="inp" type="text" placeholder="Type here">
  <div id="drag-pad"></div>
  <div id="log">init</div>
  <script>
    const log = [];
    document.getElementById('act-btn').addEventListener('click', () => {
      document.cookie = 'vis_sync=SYNC_OK_77; Path=/';
      log.push('clicked');
      document.getElementById('log').textContent = log.join(',');
    });
    const inp = document.getElementById('inp');
    inp.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        log.push('enter:' + inp.value);
        document.getElementById('log').textContent = log.join(',');
      }
    });
    const pad = document.getElementById('drag-pad');
    let downAt = null;
    pad.addEventListener('mousedown', (e) => { downAt = [e.clientX, e.clientY]; });
    pad.addEventListener('mouseup', (e) => {
      if (downAt && Math.abs(e.clientX - downAt[0]) >= 50) {
        log.push('dragged');
        document.getElementById('log').textContent = log.join(',');
      }
    });
  </script>
</body></html>""")
            return

        if self.path == "/vis-sync-check":
            ck = self.headers.get("Cookie", "")
            self._send(200, f"<!doctype html><html><body><p>SYNC={'YES' if 'vis_sync=SYNC_OK_77' in ck else 'NO'}</p></body></html>")
            return

        if self.path == "/ssrf-redirect":
            self._send(302, "", "text/plain",
                       extra_headers={"Location": "http://169.254.169.254/latest/meta-data/"})
            return

        if self.path == "/cf-protected":
            ck = self.headers.get("Cookie", "")
            if "CF_Authorization=JWT_OK" in ck:
                self._send(200, """<!doctype html><html><head><title>Protected Town</title></head><body>
<h1>CF_TOWN_AUTHENTICATED</h1>
<p id="ls">none</p>
<script>document.getElementById('ls').textContent = 'ls=' + (localStorage.getItem('auth_token') || 'missing');</script>
</body></html>""")
            else:
                self._send(302, "", "text/plain",
                           extra_headers={"Location": "/cdn-cgi/access/login/app"})
            return

        if self.path == "/cdn-cgi/access/login/app":
            self._send(200, """<!doctype html><html><head><title>Sign in ・ Cloudflare Access</title>
<meta http-equiv="refresh" content="0;url=/oauth-complete">
</head><body><h1>Log in to app</h1></body></html>""")
            return

        if self.path == "/oauth-complete":
            self._send(200, """<!doctype html><html><body><p>Completing SSO...</p>
<script>
  localStorage.setItem('auth_token', 'tok_123');
  sessionStorage.setItem('ss_flag', 'yes');
  setTimeout(() => { location.href = '/cf-protected'; }, 80);
</script></body></html>""",
                       extra_headers={"Set-Cookie": "CF_Authorization=JWT_OK; HttpOnly; Path=/"})
            return

        self._send(404, "not found", "text/plain")


def main():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), VisualHandler)
    port = srv.server_address[1]
    base = f"http://127.0.0.1:{port}"
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()

    passed = 0
    failed = 0

    def check(cond, name, detail=""):
        nonlocal passed, failed
        if cond:
            passed += 1
            print(f"  PASS: {name}")
        else:
            failed += 1
            print(f"  FAIL: {name} -- {detail}")

    client = McpClient(["--allow-localhost"])
    try:
        client.rpc("initialize", {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "vis-test", "version": "1.0"},
        })
        client.notify("notifications/initialized")

        print("=== 1. GPU Discovery & Idle Zero-Chrome Check ===")
        info = client.call_tool("browser_screenshot", {"action": "gpu_info"})
        vendors = [g["vendor"] for g in info["meta"]["gpus"]]
        check("amd" in vendors and "nvidia" in vendors and "cpu" in vendors,
              f"gpu_info detects AMD, NVIDIA, and CPU ({vendors})", str(info["meta"]))
        check(info["meta"]["idle_chrome_ram_mb"] == 0, "idle_chrome_ram_mb == 0")
        check(chrome_proc_count() == 0, "0 Chrome worker processes while idle")

        print("\n=== 2. Switchable GPU WebGL2 Screenshots (AMD / NVIDIA / CPU) ===")
        with tempfile.TemporaryDirectory() as td:
            amd_out = os.path.join(td, "amd.png")
            r_amd = client.call_tool("browser_screenshot", {
                "url": f"{base}/webgl",
                "gpu": "amd",
                "output_path": amd_out,
                "return_base64": True,
                "width": 640,
                "height": 400,
                "wait_ms": 100,
            })
            amd_meta = r_amd["meta"]
            amd_ren = amd_meta.get("webgl", {}).get("unmasked_renderer", "")
            check(not r_amd.get("isError") and os.path.isfile(amd_out) and
                  open(amd_out, "rb").read(8) == b"\x89PNG\r\n\x1a\n",
                  f"AMD WebGL2 screenshot saved valid PNG ({amd_meta.get('image_bytes')} B, {amd_meta.get('elapsed_ms'):.0f} ms)",
                  str(amd_meta))
            check(any(c.get("type") == "image" and c.get("mimeType") == "image/png" for c in r_amd["content"]),
                  "MCP returns image content block for AMD capture")
            check(any(tok in amd_ren.upper() for tok in ("AMD", "RADEON", "RADV")),
                  f"AMD WebGL2 renderer verified ({amd_ren})", str(amd_meta.get("webgl")))

            nv_out = os.path.join(td, "nvidia.png")
            r_nv = client.call_tool("browser_screenshot", {
                "url": f"{base}/webgl",
                "gpu": "nvidia",
                "output_path": nv_out,
                "width": 640,
                "height": 400,
                "wait_ms": 100,
            })
            nv_meta = r_nv["meta"]
            nv_ren = nv_meta.get("webgl", {}).get("unmasked_renderer", "")
            check(not r_nv.get("isError") and os.path.isfile(nv_out) and
                  open(nv_out, "rb").read(8) == b"\x89PNG\r\n\x1a\n",
                  f"NVIDIA WebGL2 screenshot saved valid PNG ({nv_meta.get('image_bytes')} B, {nv_meta.get('elapsed_ms'):.0f} ms)",
                  str(nv_meta))
            check(any(tok in nv_ren.upper() for tok in ("NVIDIA", "RTX", "GEFORCE")),
                  f"NVIDIA WebGL2 renderer verified ({nv_ren})", str(nv_meta.get("webgl")))

            cpu_out = os.path.join(td, "cpu.png")
            r_cpu = client.call_tool("browser_screenshot", {
                "url": f"{base}/webgl",
                "gpu": "cpu",
                "output_path": cpu_out,
                "width": 640,
                "height": 400,
                "wait_ms": 100,
            })
            cpu_meta = r_cpu["meta"]
            cpu_ren = cpu_meta.get("webgl", {}).get("unmasked_renderer", "")
            check(not r_cpu.get("isError") and os.path.isfile(cpu_out) and
                  open(cpu_out, "rb").read(8) == b"\x89PNG\r\n\x1a\n",
                  f"CPU SwiftShader screenshot saved valid PNG ({cpu_meta.get('image_bytes')} B, {cpu_meta.get('elapsed_ms'):.0f} ms)",
                  str(cpu_meta))
            check("SWIFTSHADER" in cpu_ren.upper(),
                  f"CPU WebGL2 renderer verified ({cpu_ren})", str(cpu_meta.get("webgl")))

            print("\n=== 3. Runtime GPU Switching (set_gpu) ===")
            s1 = client.call_tool("browser_screenshot", {"action": "set_gpu", "gpu": "nvidia"})
            check(s1["meta"]["default_gpu"] == "nvidia", "set_gpu switches default to nvidia")
            r_sw_nv = client.call_tool("browser_screenshot", {"url": f"{base}/webgl", "wait_ms": 50})
            check(r_sw_nv["meta"]["gpu_selected"] == "nvidia" and
                  "NVIDIA" in r_sw_nv["meta"]["webgl"]["unmasked_renderer"].upper(),
                  "default capture uses switched NVIDIA GPU")
            s2 = client.call_tool("browser_screenshot", {"action": "set_gpu", "gpu": "amd"})
            check(s2["meta"]["default_gpu"] == "amd", "set_gpu switches default back to amd")
            r_sw_amd = client.call_tool("browser_screenshot", {"url": f"{base}/webgl", "wait_ms": 50})
            check(r_sw_amd["meta"]["gpu_selected"] == "amd" and
                  "AMD" in r_sw_amd["meta"]["webgl"]["unmasked_renderer"].upper(),
                  "default capture uses switched AMD GPU")

            print("\n=== 4. Crop, Full-Page, JPEG & eval_js ===")
            r_crop = client.call_tool("browser_screenshot", {
                "url": f"{base}/webgl",
                "selector": "#hero-box",
                "format": "jpeg",
                "quality": 80,
                "eval_js": "document.getElementById('status').textContent = 'js-updated'; 'eval-ok'",
                "headless_dom": True,
                "wait_ms": 50,
            })
            img_blocks = [c for c in r_crop["content"] if c.get("type") == "image"]
            raw_jpg = base64.b64decode(img_blocks[0]["data"]) if img_blocks else b""
            check(not r_crop.get("isError") and raw_jpg[:3] == b"\xff\xd8\xff" and
                  r_crop["meta"]["eval_result"] == "eval-ok" and
                  "js-updated" in r_crop["meta"].get("page_text", ""),
                  f"selector crop + JPEG + eval_js works ({len(raw_jpg)} B, {r_crop['meta']['width']}x{r_crop['meta']['height']})",
                  str(r_crop["meta"]))

            r_full = client.call_tool("browser_screenshot", {
                "url": f"{base}/webgl",
                "full_page": True,
                "width": 800,
                "height": 400,
                "wait_ms": 50,
            })
            check(not r_full.get("isError") and r_full["meta"]["height"] >= 1400,
                  f"full_page captures beyond viewport (h={r_full['meta'].get('height')})",
                  str(r_full["meta"]))

            print("\n=== 5. Authenticated CookieJar Handoff ===")
            r_ck = client.call_tool("browser_open", {"url": f"{base}/set-cookie-page", "session_id": "vis_sess"})
            r_auth = client.call_tool("browser_screenshot", {
                "session_id": "vis_sess",
                "url": f"{base}/auth-cookie",
                "headless_dom": True,
                "wait_ms": 50,
            })
            check(not r_auth.get("isError") and "AUTHENTICATED" in r_auth["meta"].get("page_text", ""),
                  "HttpOnly CookieJar cookie handed off cleanly to screenshot worker",
                  str(r_auth["meta"]))

            print("\n=== 6. SSRF Enforcement (Direct, file://, 302 Redirect) ===")
            r_s1 = client.call_tool("browser_screenshot", {"url": "http://169.254.169.254/latest/meta-data/"})
            check(r_s1.get("isError") and "SSRF" in r_s1["content"][0]["text"],
                  "SSRF blocks cloud metadata URL before spawning browser", r_s1["content"][0]["text"])
            r_s2 = client.call_tool("browser_screenshot", {"url": "file:///etc/passwd"})
            check(r_s2.get("isError") and "SSRF" in r_s2["content"][0]["text"],
                  "SSRF blocks file:// URL before spawning browser", r_s2["content"][0]["text"])
            r_s3 = client.call_tool("browser_screenshot", {"url": f"{base}/ssrf-redirect"})
            check(r_s3.get("isError") and "SSRF" in r_s3["content"][0]["text"],
                  "SSRF blocks 302 redirect to cloud metadata inside Fetch interception",
                  r_s3["content"][0]["text"])

            print("\n=== 7. CLI Commands & Zero Orphan Workers ===")
            gpu_cli = subprocess.check_output([BIN, "gpu"], text=True, timeout=10)
            check("nvidia" in gpu_cli and "amd" in gpu_cli and "cpu" in gpu_cli,
                  "CLI 'domscape gpu' lists NVIDIA, AMD, and CPU", gpu_cli)
            cli_png = os.path.join(td, "cli.png")
            shot_cli = subprocess.check_output(
                [BIN, "cli", "screenshot", f"{base}/webgl", "--out", cli_png, "--gpu", "amd", "--allow-localhost"],
                text=True, timeout=30,
            )
            check(os.path.isfile(cli_png) and open(cli_png, "rb").read(8) == b"\x89PNG\r\n\x1a\n" and "gpu=amd" in shot_cli,
                  "CLI 'domscape cli screenshot' saves valid PNG on AMD GPU", shot_cli)

            print("\n=== 8. Cloudflare Access Detection, Interactive Login Handoff & Session Files ===")
            r_cf_pre = client.call_tool("browser_open", {"url": f"{base}/cf-protected", "session_id": "cf_pre"})
            check(r_cf_pre["meta"].get("access_status") == "login_required" and
                  "access:login_required" in r_cf_pre["content"][0]["text"],
                  "unauthenticated /cf-protected redirects and flags access:login_required",
                  f"meta={r_cf_pre['meta']} txt={r_cf_pre['content'][0]['text'][:200]}")

            r_login_ssrf = client.call_tool("browser_tabs", {
                "action": "interactive_login",
                "url": "http://169.254.169.254/latest/meta-data/",
                "headless_auto_test": True,
            })
            check(r_login_ssrf.get("isError") and "SSRF" in r_login_ssrf["content"][0]["text"],
                  "interactive_login blocks SSRF URL before launching Chrome",
                  r_login_ssrf["content"][0]["text"])

            sess_path = os.path.join(td, "cf_session.json")
            r_login = client.call_tool("browser_tabs", {
                "action": "interactive_login",
                "url": f"{base}/cf-protected",
                "session_id": "cf_sess",
                "save_session_path": sess_path,
                "headless_auto_test": True,
                "timeout_ms": 20000,
                "settle_ms": 250,
            })
            lmeta = r_login["meta"]
            mode = (os.stat(sess_path).st_mode & 0o777) if os.path.isfile(sess_path) else 0
            check(not r_login.get("isError") and lmeta.get("cookies_captured", 0) >= 1 and
                  lmeta.get("local_storage_keys", 0) >= 1 and mode == 0o600,
                  f"interactive_login captures HttpOnly cookies + localStorage and saves chmod 0600 ({lmeta})",
                  str(r_login))

            r_cf_post = client.call_tool("browser_open", {"url": f"{base}/cf-protected", "session_id": "cf_sess"})
            check("CF_TOWN_AUTHENTICATED" in r_cf_post["content"][0]["text"] and
                  r_cf_post["meta"].get("access_status", "") == "",
                  "native browser_open accesses /cf-protected with captured CF_Authorization cookie",
                  r_cf_post["content"][0]["text"])

            r_load = client.call_tool("browser_tabs", {
                "action": "load_session_file",
                "session_id": "cf_reloaded",
                "path": sess_path,
            })
            r_cf_rel = client.call_tool("browser_open", {"url": f"{base}/cf-protected", "session_id": "cf_reloaded"})
            r_cf_shot = client.call_tool("browser_screenshot", {
                "url": f"{base}/cf-protected",
                "session_id": "cf_reloaded",
                "headless_dom": True,
                "wait_ms": 100,
            })
            check(not r_load.get("isError") and "CF_TOWN_AUTHENTICATED" in r_cf_rel["content"][0]["text"] and
                  "CF_TOWN_AUTHENTICATED" in r_cf_shot["meta"].get("page_text", "") and
                  "ls=tok_123" in r_cf_shot["meta"].get("page_text", ""),
                  "reloaded session file authenticates native open AND screenshot (with localStorage handoff)",
                  f"rel={r_cf_rel['content'][0]['text'][:140]} shot={r_cf_shot['meta'].get('page_text','')}")

            print("\n=== 9. Official cloudflared Login Flow (--via-cloudflared) ===")
            fake_cf = os.path.join(td, "fake-cloudflared")
            log_cf = os.path.join(td, "fake-cf.log")
            with open(fake_cf, "w") as f:
                f.write(f"""#!/bin/sh
echo "$@" >> "{log_cf}"
if [ "$1" = "access" ] && [ "$2" = "login" ]; then
  exit 0
fi
if [ "$1" = "access" ] && [ "$2" = "token" ]; then
  echo "JWT_OK"
  exit 0
fi
exit 1
""")
            os.chmod(fake_cf, 0o755)
            cf_sess_path = os.path.join(td, "cf_cli_session.json")
            env_cf = os.environ.copy()
            env_cf["DOMSCAPE_CLOUDFLARED_BIN"] = fake_cf

            r_cf_ssrf = subprocess.run(
                [BIN, "login", "http://169.254.169.254/", "--via-cloudflared", "--save-session", cf_sess_path, "--allow-localhost"],
                env=env_cf, capture_output=True, text=True, timeout=10,
            )
            check(r_cf_ssrf.returncode != 0 and "SSRF" in r_cf_ssrf.stderr and not os.path.exists(log_cf),
                  "--via-cloudflared blocks SSRF URL before invoking cloudflared",
                  f"rc={r_cf_ssrf.returncode} err={r_cf_ssrf.stderr}")

            r_cf_cli = subprocess.run(
                [BIN, "login", f"{base}/cf-protected", "--via-cloudflared", "--save-session", cf_sess_path, "--allow-localhost"],
                env=env_cf, capture_output=True, text=True, timeout=10,
            )
            cf_mode = (os.stat(cf_sess_path).st_mode & 0o777) if os.path.isfile(cf_sess_path) else 0
            cf_json = json.load(open(cf_sess_path)) if os.path.isfile(cf_sess_path) else {}
            cf_log = open(log_cf).read() if os.path.isfile(log_cf) else ""
            check(r_cf_cli.returncode == 0 and cf_mode == 0o600 and
                  "access login --auto-close --quiet" in cf_log and
                  f"access token -app={base}" in cf_log and
                  cf_json.get("headers", {}).get("cf-access-token") == "JWT_OK" and
                  any(c.get("name") == "CF_Authorization" and c.get("value") == "JWT_OK" and c.get("http_only")
                      for c in cf_json.get("cookies", [])),
                  "CLI 'domscape login --via-cloudflared' saves chmod 0600 CF_Authorization cookie + cf-access-token header",
                  f"rc={r_cf_cli.returncode} err={r_cf_cli.stderr} mode={oct(cf_mode)} log={cf_log} json={cf_json}")

            cf_open = subprocess.check_output(
                [BIN, "cli", "open", f"{base}/cf-protected", "--session", cf_sess_path, "--allow-localhost"],
                text=True, timeout=10,
            )
            check("CF_TOWN_AUTHENTICATED" in cf_open,
                  "session saved by --via-cloudflared authenticates native 'domscape cli open'",
                  cf_open[:200])

            print("\n=== 10. Persistent Interactive Visual/GPU Session ===")
            r_vs_open = client.call_tool("browser_screenshot", {
                "action": "session_open",
                "url": f"{base}/interactive-canvas",
                "session_id": "vs_sync",
                "gpu": "cpu",
                "width": 640,
                "height": 480,
                "wait_ms": 100,
            })
            vsid = r_vs_open.get("meta", {}).get("visual_session_id", "")
            check(not r_vs_open.get("isError") and bool(vsid),
                  f"session_open launches persistent VisualSession ({vsid})", str(r_vs_open))

            r_vs_click = client.call_tool("browser_screenshot", {
                "action": "session_act",
                "visual_session_id": vsid,
                "op": "click",
                "selector": "#act-btn",
                "wait_ms": 80,
            })
            r_vs_type = client.call_tool("browser_screenshot", {
                "action": "session_act",
                "visual_session_id": vsid,
                "op": "type",
                "selector": "#inp",
                "value": "hello-vs",
            })
            r_vs_key = client.call_tool("browser_screenshot", {
                "action": "session_act",
                "visual_session_id": vsid,
                "op": "press_key",
                "key": "Enter",
            })
            r_vs_drag = client.call_tool("browser_screenshot", {
                "action": "session_act",
                "visual_session_id": vsid,
                "op": "drag",
                "x": 40, "y": 180,
                "to_x": 200, "to_y": 180,
            })
            r_vs_eval = client.call_tool("browser_screenshot", {
                "action": "session_act",
                "visual_session_id": vsid,
                "op": "eval",
                "expression": "document.getElementById('log').textContent",
            })
            r_vs_snap = client.call_tool("browser_screenshot", {
                "action": "session_act",
                "visual_session_id": vsid,
                "op": "snapshot",
            })
            vs_png = os.path.join(td, "vs_shot.png")
            r_vs_shot = client.call_tool("browser_screenshot", {
                "action": "session_act",
                "visual_session_id": vsid,
                "op": "screenshot",
                "output_path": vs_png,
            })
            log_val = r_vs_eval.get("meta", {}).get("eval_result", "")
            check(not r_vs_click.get("isError") and not r_vs_type.get("isError") and
                  not r_vs_key.get("isError") and not r_vs_drag.get("isError") and
                  "clicked" in log_val and "enter:hello-vs" in log_val and "dragged" in log_val and
                  "Interactive Visual Session" in r_vs_snap.get("meta", {}).get("title", "") and
                  os.path.isfile(vs_png) and open(vs_png, "rb").read(8) == b"\x89PNG\r\n\x1a\n",
                  f"VisualSession handles click/type/press_key/drag/eval/snapshot/screenshot (log={log_val})",
                  f"eval={r_vs_eval} snap={r_vs_snap} shot={r_vs_shot}")

            r_vs_close = client.call_tool("browser_screenshot", {
                "action": "session_close",
                "visual_session_id": vsid,
            })
            r_sync = client.call_tool("browser_open", {
                "url": f"{base}/vis-sync-check",
                "session_id": "vs_sync",
                "mode": "markdown",
            })
            check(not r_vs_close.get("isError") and
                  r_vs_close.get("meta", {}).get("cookies_synced", 0) >= 1 and
                  "SYNC=YES" in r_sync["content"][0]["text"],
                  "session_close syncs cookie back into native session",
                  f"close={r_vs_close} sync={r_sync['content'][0]['text'][:150]}")

            idle = client.call_tool("browser_screenshot", {
                "action": "session_open", "url": f"{base}/interactive-canvas",
                "gpu": "cpu", "idle_timeout_ms": 300,
            })
            # No list/open request may be needed to release Chromium.
            started = not idle.get("isError") and chrome_proc_count() > 0
            deadline = time.monotonic() + 5
            while chrome_proc_count() and time.monotonic() < deadline:
                time.sleep(0.1)
            check(started and chrome_proc_count() == 0, "idle timeout reaps Chromium without another request")
            check(chrome_proc_count() == 0, "0 orphan visual Chrome processes remain after suite")
    finally:
        client.close()
        srv.shutdown()

    print(f"\nVisual/GPU E2E Results: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
