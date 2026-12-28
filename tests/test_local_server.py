#!/usr/bin/env python3
"""Local fixture HTTP server for 100% Chrome-free aibrowser E2E, SPA, ESM, VDOM, and RAM tests."""

import http.server
import json
import socketserver
import threading
import time
import urllib.parse


class CrossOriginIframeHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path.startswith("/iframe"):
            html = """<!doctype html>
<html><head><title>Embedded Payment Frame</title></head>
<body>
  <h3>Embedded Cross-Origin Frame</h3>
  <button id="iframe-btn">Approve inside iframe</button>
  <p id="iframe-status">Waiting for frame click</p>
  <script>
    document.getElementById('iframe-btn').addEventListener('click', () => {
      document.getElementById('iframe-status').textContent = 'Iframe Approved!';
    });
  </script>
</body></html>"""
            body = html.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()


class MainFixtureHandler(http.server.BaseHTTPRequestHandler):
    iframe_port = 0
    stats = {"img_hits": 0, "font_hits": 0, "css_hits": 0, "api_hits": 0}
    stats_lock = threading.Lock()

    def log_message(self, format, *args):
        pass

    def _send(self, code, body, content_type="text/html; charset=utf-8", cookies=None, location=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if cookies:
            for c in cookies:
                self.send_header("Set-Cookie", c)
        if location:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(body)

    def _parse_cookies(self):
        hdr = self.headers.get("Cookie", "")
        out = {}
        for part in hdr.split(";"):
            part = part.strip()
            if "=" in part:
                k, v = part.split("=", 1)
                out[k.strip()] = v.strip()
        return out

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/static":
            nav_items = "".join(f'<a href="/nav/{i}">Nav {i}</a> ' for i in range(12))
            hidden_noise = "".join(f'<div style="display:none">Hidden noise {i} {"x"*120}</div>' for i in range(40))
            svg_bloat = f'<svg viewBox="0 0 100 100"><path d="{"M0 0 L10 10 " * 200}"/></svg>'
            script_bloat = f'<script type="application/ld+json">{{"noise":"{"z"*3000}"}}</script>'
            html = f"""<!doctype html>
<html><head><title>AI Agent Browser Guide</title>
<style>.secret {{ display: none; }} .ad {{ visibility: hidden; }}</style>
</head><body>
  {script_bloat}
  <nav>{nav_items}</nav>
  <main>
    <h1>Designing Zero-Pixel Browsers</h1>
    <p>AI agents consume structured semantic trees instead of rendered pixels, cutting memory by over 95 percent.</p>
    <p class="secret">DO NOT SHOW THIS HIDDEN TEXT</p>
    {svg_bloat}
    {hidden_noise}
    <a href="/login">Go to Login</a>
    <table>
      <tr><th>Engine</th><th>RAM</th></tr>
      <tr><td>AiBrowser Native</td><td>10 MB</td></tr>
      <tr><td>Headless Chrome</td><td>582 MB</td></tr>
    </table>
  </main>
  <footer>Copyright 2026 Boilerplate Footer Text {"blah " * 80}</footer>
</body></html>"""
            self._send(200, html)
            return

        if path == "/login":
            self._send(200, """<!doctype html>
<html><head><title>Sign In</title></head>
<body><main><h1>Sign In</h1>
  <form method="POST" action="/login">
    <label for="user">Username</label>
    <input id="user" name="username" type="text" placeholder="Username">
    <label for="pass">Password</label>
    <input id="pass" name="password" type="password" placeholder="Password">
    <button type="submit">Log in</button>
  </form>
</main></body></html>""")
            return

        if path == "/dashboard":
            user = self._parse_cookies().get("session_user", "")
            if not user:
                self._send(302, "", location="/login")
                return
            self._send(200, f"""<!doctype html>
<html><head><title>Dashboard</title></head>
<body><main><h1>Welcome, {user}</h1><p>Authenticated via canonical CookieJar.</p></main></body></html>""")
            return

        if path == "/light-js":
            self._send(200, """<!doctype html>
<html><head><title>Light JS Counter</title></head>
<body>
  <main>
    <h1>Native QuickJS App</h1>
    <p>Counter value: <span id="count">0</span></p>
    <button id="inc">Increment</button>
    <button id="toggle" aria-expanded="false">Details</button>
    <div id="panel" hidden>Hidden panel revealed by QuickJS!</div>
  </main>
  <script>
    let count = 0;
    document.getElementById('inc').addEventListener('click', () => {
      count++;
      document.getElementById('count').textContent = String(count);
    });
    document.getElementById('toggle').addEventListener('click', () => {
      const btn = document.getElementById('toggle');
      const panel = document.getElementById('panel');
      const open = btn.getAttribute('aria-expanded') === 'true';
      btn.setAttribute('aria-expanded', open ? 'false' : 'true');
      panel.hidden = open;
    });
  </script>
</body></html>""")
            return

        if path == "/auth-check":
            tok = self._parse_cookies().get("spa_auth", "MISSING")
            self._send(200, f"""<!doctype html>
<html><head><title>Auth Check</title></head>
<body><main><h1>Auth Check</h1><p id="auth-val">spa_auth={tok}</p></main></body></html>""")
            return

        if path == "/popup":
            self._send(200, """<!doctype html>
<html><head><title>Popup Tab</title></head>
<body><main><h1>Popup Window Loaded</h1><p>Opened from target=_blank link.</p></main></body></html>""")
            return

        if path == "/api/spa-data":
            with self.stats_lock:
                self.stats["api_hits"] += 1
            time.sleep(0.35)
            self._send(200, json.dumps({"status": "Hydrated OK", "items": ["Alpha", "Beta"]}),
                       content_type="application/json")
            return

        if path == "/api/search":
            q = qs.get("q", [""])[0].lower()
            catalog = ["VectorDB", "QuickJS Runtime", "Zero-Pixel DOM", "MCP Protocol", "Shadow Router"]
            matches = [x for x in catalog if q in x.lower()]
            time.sleep(0.05)
            self._send(200, json.dumps({"results": matches}), content_type="application/json")
            return

        if path == "/assets/app.css":
            with self.stats_lock:
                self.stats["css_hits"] += 1
            self._send(200, """
              body { font-family: sans-serif; margin: 0; }
              .hidden-by-css { display: none !important; }
              .overlay { position: fixed; inset: 0; z-index: 9999; }
              .bg-target { position: fixed; top: 20px; left: 20px; z-index: 1; }
              #modal-backdrop { position: fixed; top: 0; left: 0; width: 100vw; height: 100vh; z-index: 5000; }
            """, content_type="text/css")
            return

        if path == "/assets/hero.png":
            with self.stats_lock:
                self.stats["img_hits"] += 1
            self._send(200, b"\x89PNG\r\n\x1a\n", content_type="image/png")
            return

        if path == "/assets/font.woff2":
            with self.stats_lock:
                self.stats["font_hits"] += 1
            self._send(200, b"wOF2", content_type="font/woff2")
            return

        if path == "/stats":
            with self.stats_lock:
                data = dict(self.stats)
            self._send(200, json.dumps(data), content_type="application/json")
            return

        if path == "/heavy-spa":
            iframe_url = f"http://127.0.0.1:{self.iframe_port}/iframe"
            self._send(200, f"""<!doctype html>
<html>
<head>
  <title>Heavy Complex SPA</title>
  <link rel="stylesheet" href="/assets/app.css">
</head>
<body>
  <div id="root"></div>
  <noscript>You need to enable JavaScript to run this app.</noscript>
  <script type="module">
    const root = document.getElementById('root');
    root.innerHTML = '<div aria-busy="true">Loading workspace...</div>';

    const img = new Image(); img.src = '/assets/hero.png';
    try {{
      const f = new FontFace('BlockedFont', 'url(/assets/font.woff2)');
      f.load().catch(() => {{}});
    }} catch (_) {{}}

    const res = await fetch('/api/spa-data');
    const data = await res.json();

    root.innerHTML = `
      <main>
        <h1>Complex SPA Console</h1>
        <p id="hydrate-status">${{data.status}} (${{data.items.join(', ')}})</p>
        <p class="hidden-by-css">CSS HIDDEN MUST NOT APPEAR</p>

        <section>
          <h2>Controlled Input Form</h2>
          <input id="ctrl-input" type="text" placeholder="Project name" aria-label="Project name">
          <p id="preview">Preview: (empty)</p>
          <button id="submit-btn" disabled>Create Project</button>
          <p id="created-msg"></p>
        </section>

        <section>
          <button id="bg-btn" class="bg-target">Background Action</button>
          <p id="bg-result">Background idle</p>
        </section>

        <section>
          <div id="shadow-host"></div>
          <p id="shadow-result">Shadow idle</p>
        </section>

        <section>
          <button id="alert-btn">Trigger Alert</button>
          <a id="popup-link" href="/popup" target="_blank">Open Popup Tab</a>
          <button id="spa-login-btn">Set SPA Auth Cookie</button>
          <p id="auth-msg"></p>
        </section>

        <section>
          <iframe title="Embedded Frame" src="{iframe_url}" width="400" height="120"></iframe>
        </section>

        <div id="modal-backdrop" class="overlay" role="dialog" aria-label="Consent Modal">
          <div class="modal-card">
            <p>Please accept cookies to unlock controls.</p>
            <button id="accept-modal">Accept &amp; Dismiss</button>
          </div>
        </div>
      </main>
    `;

    const inp = document.getElementById('ctrl-input');
    const prev = document.getElementById('preview');
    const submitBtn = document.getElementById('submit-btn');
    inp.addEventListener('input', (e) => {{
      if (!e.isTrusted) return;
      const v = e.target.value;
      prev.textContent = 'Preview: ' + (v || '(empty)');
      submitBtn.disabled = v.trim().length === 0;
    }});
    submitBtn.addEventListener('click', () => {{
      document.getElementById('created-msg').textContent = 'Created: ' + inp.value;
    }});

    document.getElementById('accept-modal').addEventListener('click', () => {{
      document.getElementById('modal-backdrop').remove();
    }});
    document.getElementById('bg-btn').addEventListener('click', () => {{
      document.getElementById('bg-result').textContent = 'Background Clicked!';
    }});

    const sh = document.getElementById('shadow-host').attachShadow({{ mode: 'open' }});
    sh.innerHTML = '<button id="sh-btn">Shadow Action Button</button>';
    sh.getElementById('sh-btn').addEventListener('click', () => {{
      document.getElementById('shadow-result').textContent = 'Shadow Clicked OK!';
    }});

    document.getElementById('alert-btn').addEventListener('click', () => {{
      alert('Hello from SPA alert');
    }});

    document.getElementById('spa-login-btn').addEventListener('click', () => {{
      document.cookie = 'spa_auth=verified_native_spa; path=/';
      document.getElementById('auth-msg').textContent = 'SPA cookie written';
    }});
  </script>
</body>
</html>""")
            return

        # Multi-file ES Modules + importmap + Custom Elements + MutationObserver
        if path == "/esm/state.js":
            self._send(200, "export let count = 0; export function inc() { return ++count; }",
                       content_type="application/javascript")
            return
        if path == "/esm/widget.js":
            self._send(200, """
import { inc } from '@app/state.js';
export class AiCounter extends HTMLElement {
  connectedCallback() {
    const sr = this.attachShadow({ mode: 'open' });
    sr.innerHTML = '<button id="ce-inc">Component +1</button><span id="ce-val">0</span>';
    sr.getElementById('ce-inc').addEventListener('click', () => {
      const n = inc();
      sr.getElementById('ce-val').textContent = String(n);
      this.setAttribute('data-count', String(n));
    });
  }
}
""", content_type="application/javascript")
            return
        if path == "/esm/main.js":
            self._send(200, """
import { AiCounter } from './widget.js';
customElements.define('ai-counter', AiCounter);
const el = document.getElementById('counter-el');
const mirror = document.getElementById('mirror');
new MutationObserver(() => {
  mirror.textContent = 'Observed count=' + el.getAttribute('data-count');
}).observe(el, { attributes: true });
document.getElementById('esm-ready').textContent = 'ESM Graph Loaded OK';
""", content_type="application/javascript")
            return
        if path == "/esm-app":
            self._send(200, """<!doctype html>
<html><head><title>ESM Custom Element App</title>
<script type="importmap">
{ "imports": { "@app/state.js": "/esm/state.js" } }
</script>
</head><body>
  <main>
    <h1>ES Module App</h1>
    <p id="esm-ready">Loading modules...</p>
    <ai-counter id="counter-el" data-count="0"></ai-counter>
    <p id="mirror">Observed count=0</p>
  </main>
  <script type="module" src="/esm/main.js"></script>
</body></html>""")
            return

        # React-style VDOM SPA with MessageChannel scheduler, DocumentFragment, pushState, async search
        if path == "/vdom-spa":
            self._send(200, """<!doctype html>
<html><head><title>VDOM Async SPA</title></head>
<body>
  <main>
    <h1>VDOM Scheduler SPA</h1>
    <nav>
      <button id="tab-search" role="tab" aria-selected="true">Search Tab</button>
      <button id="tab-settings" role="tab" aria-selected="false">Settings Tab</button>
    </nav>
    <div id="view-root"></div>
  </main>
  <script>
    const ch = new MessageChannel();
    const q = [];
    ch.port2.onmessage = () => { const fn = q.shift(); if (fn) fn(); };
    const schedule = (fn) => { q.push(fn); ch.port1.postMessage(1); };

    const view = document.getElementById('view-root');
    let timer = null;

    function renderList(items) {
      const frag = document.createDocumentFragment();
      for (const item of items) {
        const p = document.createElement('p');
        p.textContent = 'Result: ' + item;
        frag.appendChild(p);
      }
      const resBox = document.getElementById('results');
      if (resBox) { resBox.innerHTML = ''; resBox.appendChild(frag); }
    }

    function renderSearch() {
      history.pushState({ tab: 'search' }, '', '/vdom-spa?tab=search');
      view.innerHTML = '<input id="s-inp" type="search" placeholder="Filter modules" aria-label="Filter modules"><div id="results"></div>';
      const inp = document.getElementById('s-inp');
      inp.addEventListener('input', (e) => {
        clearTimeout(timer);
        timer = setTimeout(() => {
          fetch('/api/search?q=' + encodeURIComponent(e.target.value))
            .then(r => r.json())
            .then(d => schedule(() => renderList(d.results)));
        }, 30);
      });
      schedule(() => renderList(['VectorDB', 'QuickJS Runtime', 'Zero-Pixel DOM']));
    }

    function renderSettings() {
      history.pushState({ tab: 'settings' }, '', '/vdom-spa?tab=settings');
      schedule(() => { view.innerHTML = '<p>Settings Pane Loaded via MessageChannel</p>'; });
    }

    document.getElementById('tab-search').addEventListener('click', renderSearch);
    document.getElementById('tab-settings').addEventListener('click', renderSettings);
    renderSearch();
  </script>
</body></html>""")
            return

        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/login":
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length).decode("utf-8")
            user = urllib.parse.parse_qs(body).get("username", ["guest"])[0]
            self._send(302, "", cookies=[f"session_user={user}; Path=/; HttpOnly"], location="/dashboard")
            return
        self._send(404, "Not found", "text/plain")


class ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def start_servers():
    iframe_srv = ThreadedServer(("127.0.0.1", 0), CrossOriginIframeHandler)
    MainFixtureHandler.iframe_port = iframe_srv.server_address[1]
    main_srv = ThreadedServer(("127.0.0.1", 0), MainFixtureHandler)
    threading.Thread(target=iframe_srv.serve_forever, daemon=True).start()
    threading.Thread(target=main_srv.serve_forever, daemon=True).start()
    return main_srv, main_srv.server_address[1], iframe_srv, iframe_srv.server_address[1]


if __name__ == "__main__":
    ms, mp, isrv, ip = start_servers()
    print(f"Main fixture server: http://127.0.0.1:{mp}/ (iframe port {ip})", flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        ms.shutdown()
        isrv.shutdown()
