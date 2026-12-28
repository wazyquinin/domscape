#!/usr/bin/env python3
"""confirm()/prompt() must be cancelled unless the agent approves the action."""
import os, sys, threading, http.server

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_e2e_mcp import McpClient

posts = []
PAGES = {
    "/link": '<a href="/done" onclick="return confirm(\'Leave?\')">Go</a>',
    "/form": '<form method="post" action="/delete" onsubmit="return confirm(\'Delete account?\')">'
             '<input name="who" value="me"><button>Delete</button></form>',
    "/btn": '<p id="s">idle</p><button onclick="document.getElementById(\'s\').textContent='
            '\'ok=\'+confirm(\'Sure?\')+\' name=\'+prompt(\'Name?\',\'bob\')">Ask</button>',
    "/load": '<p id="s"></p><script>document.getElementById("s").textContent="load="+confirm("Hi?")</script>',
    "/frame": '<iframe src="/form"></iframe>',
    **{f"/overlay/{label}": '<div style="position:fixed;top:0;left:0;width:100%;height:100%;z-index:9999">'
                            f'<p>Popup</p><button onclick="fetch(\'/{label}\', {{method:\'POST\'}})">{label}</button></div>'
       for label in ("Delete", "Close")},
}


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        body = ("<html><body>" + PAGES.get(self.path, "arrived")).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        posts.append(self.path)
        self.do_GET()


def main():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"
    results = []

    def check(name, cond, info=""):
        results.append(cond)
        print(f"  {'PASS' if cond else 'FAIL'}: {name}" + ("" if cond else f"  {info[:400]}"))

    c = McpClient(["--allow-localhost"])
    text = lambda r: str(r)

    def open_page(path):
        r = text(c.call_tool("browser_open", {"url": base + path}))
        return r.split("[tab:")[1].split()[0]

    def act(tab, **args):
        return text(c.call_tool("browser_act", {"tab_id": tab, **args}))

    r = act(open_page("/link"), action="click", ref="@e1")
    check("cancelled confirm stops a link", "arrived" not in r and "cancelled" in r, r)
    r = act(open_page("/link"), action="click", ref="@e1", accept_dialogs=True)
    check("accepted confirm follows the link", "/done" in r, r)

    for path in ("/form", "/frame"):
        tab = open_page(path)
        snap = text(c.call_tool("browser_snapshot", {"tab_id": tab}))
        ref = snap.split(' button "Delete"')[0].split()[-1].split("\\n")[-1]
        posts.clear()
        r = act(tab, action="click", ref=ref)
        check(f"{path}: cancelled confirm sends nothing", not posts, r)
        r = act(tab, action="click", ref=ref, accept_dialogs=True)
        check(f"{path}: accepted confirm submits once", posts == ["/delete"], f"{posts} {r}")

    tab = open_page("/btn")
    r = act(tab, action="click", ref="@e1")
    check("default: confirm false, prompt null", "ok=false name=null" in r, r)
    r = act(tab, action="click", ref="@e1", accept_dialogs=True)
    check("accepted: confirm true, prompt default", "ok=true name=bob" in r, r)
    r = act(tab, action="click", ref="@e1")
    check("approval does not carry over", "ok=false" in r, r)
    r = act(tab, action="batch", accept_dialogs=True, steps=[{"action": "click", "ref": "@e1"}])
    check("batch approval covers its steps", "accepted" in r, r)

    for label, want in (("Delete", []), ("Close", ["/Close"])):
        tab = open_page("/overlay/" + label)
        posts.clear()
        r = act(tab, action="dismiss_overlays")
        check(f"dismiss_overlays: {label} button {'clicked' if want else 'left alone'}", posts == want, f"{posts} {r}")

    r = text(c.call_tool("browser_open", {"url": base + "/load"}))
    check("confirm during page load is cancelled", "load=false" in r, r)

    c.close()
    srv.shutdown()
    print(f"Dialog E2E Results: {sum(results)} passed, {len(results) - sum(results)} failed")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
