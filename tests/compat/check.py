"""Attach real CDP clients to a local page or, with --high-level, drive a small site through their page APIs."""
import http.server
import json
from pathlib import Path
import subprocess
import sys
import threading
import urllib.parse
import urllib.request

HERE = Path(__file__).resolve().parent
BIN = HERE.parents[1] / "build/domscape"


PAGES = {
    "/": "<html><title>Compatibility</title><body>Local test</body></html>",
    "/shop": """<!doctype html><title>Shop</title><ul><li>One</li><li>Two</li></ul>
<form action="/find"><input id="q" name="q"><button>Search</button></form>
<button id="add" onclick="setTimeout(() => { const p = document.createElement('p'); p.id = 'late';
  p.textContent = 'Added'; document.body.append(p); }, 100)">Add</button>
<div style="height:3000px"></div><a id="below" href="/next">Next page</a>""",
    "/find": '<title>Found</title><p id="found">Found</p>',
    "/next": '<title>Next</title><p id="next">Next</p>',
}


class Page(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = PAGES.get(self.path.split("?")[0])
        self.send_response(200 if body else 404)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write((body or "").encode())


def check(client, url):
    server = subprocess.Popen([BIN, "cdp", "--port", "0", "--allow-localhost"],
                              stdout=subprocess.PIPE, text=True)
    try:
        ws = server.stdout.readline().strip().split()[1]
        base = "http://" + urllib.parse.urlsplit(ws).netloc
        with urllib.request.urlopen(base + "/json/new?" + urllib.parse.quote(url, safe=""), timeout=5) as r:
            target = json.load(r)
        if client == "chromedp":
            cmd = [sys.argv[1], ws, "Compatibility", target["id"]]
        else:
            cmd = ["node", HERE / "client.cjs", client, ws, "Compatibility"]
        mode = "page" if "--high-level" in sys.argv else "cdp"
        return subprocess.run([*cmd, mode, url.rstrip("/")], timeout=30).returncode == 0
    except subprocess.TimeoutExpired:
        return False
    finally:
        server.terminate()
        server.wait(timeout=5)


if __name__ == "__main__":
    failed = []
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Page) as fixture:
        threading.Thread(target=fixture.serve_forever, daemon=True).start()
        for client in ["Playwright", "Puppeteer", "chromedp"]:
            ok = check(client, f"http://127.0.0.1:{fixture.server_port}/")
            print(client, "PASS" if ok else "FAIL", flush=True)
            if not ok:
                failed.append(client)
        fixture.shutdown()
    sys.exit(bool(failed))
