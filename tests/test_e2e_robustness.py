#!/usr/bin/env python3
"""End-to-end tests for crashes and memory growth: DOM churn, deep nesting, tab build-up."""

import http.server
import os
import re
import resource
import sys
import threading

from test_e2e_mcp import McpClient

PASSED = 0
FAILED = 0
# Sanitizer builds use far bigger stack frames and more memory, and run scripts several times slower.
BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "build", "domscape")
with open(BIN, "rb") as f:
    SANITIZED = re.search(rb"__(asan|tsan)_init", f.read()) is not None
PAGES = {
    "/churn": "<div id=c>0</div><button onclick=\"var c=document.getElementById('c');"
              "for(var i=0;i<200;i++)c.textContent='tick '+i+' '+'x'.repeat(500)\">Tick</button>",
    "/deep": "<div>" * 20000 + "deep",
    "/deepjs": "<div id=r></div><p id=out></p><script>var r=document.getElementById('r');"
               "for(var i=0;i<20000;i++){var w=document.createElement('div');r.appendChild(w);r=w}"
               "var t=document.createElement('div');for(var i=0;i<20000;i++){var w=document.createElement('div');"
               "w.appendChild(t);t=w}document.body.appendChild(t);"
               "document.getElementById('out').textContent='JSDONE'</script>",
    # Nodes a script holds, or watches, must keep their content.
    "/held": "<div id=a><b>KEPT</b></div><div id=c>old</div><p id=out></p><script>"
             "var a=document.getElementById('a'),b=a.firstChild;a.innerHTML='';"
             "var c=document.getElementById('c'),t=c.firstChild;c.textContent='new';var seen='';"
             "new MutationObserver(function(rs){rs.forEach(function(r){r.removedNodes.forEach("
             "function(n){seen+=n.textContent})});document.getElementById('out').textContent="
             "'held='+b.textContent+','+t.textContent+' removed='+seen}).observe(document.body,"
             "{childList:true,subtree:true});var d=document.createElement('div');d.innerHTML='<i>GONE</i>';"
             "document.body.appendChild(d);d.innerHTML='x'</script>",
}
# Each page reads "café – naïve" once converted to UTF-8.
ACCENTS = "<p>caf\u00e9 \u2013 na\u00efve</p>"
ENCODED = {
    "/cp1252": ("text/html", ACCENTS.encode("cp1252")),
    "/latin1": ("text/html; charset=ISO-8859-1", ACCENTS.encode("cp1252")),
    "/meta": ("text/html", ('<meta charset="windows-1252">' + ACCENTS).encode("cp1252")),
    "/utf16": ("text/html", ACCENTS.encode("utf-16")),
    "/sjis": ("text/html; charset=Shift_JIS", "<p>\u65e5\u672c\u8a9e</p>".encode("cp932")),
    "/mislabelled": ("text/html; charset=utf-8", b"<p>bad \xc3 \xff bytes</p>"),
}


def check(cond, msg, detail=""):
    global PASSED, FAILED
    if cond:
        PASSED += 1
        print(f"  PASS: {msg}")
    else:
        FAILED += 1
        print(f"  FAIL: {msg} ({detail})")


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = self.path.split("?")[0]
        ctype, data = ENCODED.get(path) or ("text/html", ("<html><body>" + PAGES.get(path, "ok")).encode())
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def rss_mb(client):
    with open(f"/proc/{client.proc.pid}/status") as f:
        return int(re.search(r"VmRSS:\s+(\d+)", f.read()).group(1)) / 1024


def text(reply):
    return reply["content"][0]["text"]


def main():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    linux = sys.platform.startswith("linux")
    if SANITIZED:
        hard = resource.getrlimit(resource.RLIMIT_STACK)[1]
        want = 64 << 20
        resource.setrlimit(resource.RLIMIT_STACK,
                           (want if hard == resource.RLIM_INFINITY else min(want, hard), hard))

    c = McpClient(["--allow-localhost"])
    c.call_tool("browser_open", {"url": base + "/churn"})
    start = rss_mb(c) if linux else 0
    for _ in range(100):
        r = c.call_tool("browser_act", {"tab_id": "t1", "action": "click", "ref": "@e1"})
    check(not r.get("isError"), "100 clicks that rewrite page text do not crash", text(r)[:200])
    if linux and not SANITIZED:
        grown = rss_mb(c) - start
        check(grown < 4, "rewritten text is reused, not piled up", f"grew {grown:.1f} MB")

    for path, args in (("/deep", {}), ("/deepjs", {})):
        r = c.call_tool("browser_open", {"url": base + path, "session_id": path[1:], **args})
        check(not r.get("isError"), f"{path}: very deep tree does not crash", text(r)[:200])
        tab = re.search(r"tab:(t\d+)", text(r)).group(1)
        r = c.call_tool("browser_extract", {"tab_id": tab, "format": "markdown"})
        want = "deep" if path == "/deep" else "JSDONE"
        # A sanitized build hits the script time limit before /deepjs finishes building.
        if not (SANITIZED and path == "/deepjs"):
            check(want in text(r), f"{path}: content still extracted", text(r)[:200])

    r = c.call_tool("browser_open", {"url": base + "/held", "session_id": "held"})
    check("held=KEPT,old removed=GONE" in text(r), "removed nodes a script can see keep content", text(r)[:300])
    # <template> outside the HTML namespace has no content fragment.
    for i, body in enumerate(("<math><template>x", "<svg><template><math><template>y")):
        PAGES[f"/foreign{i}"] = body
        r = c.call_tool("browser_open", {"url": f"{base}/foreign{i}", "session_id": "foreign"})
        check(not r.get("isError"), f"{body}: does not crash", text(r)[:200])
    for path in ENCODED:
        r = c.call_tool("browser_open", {"url": base + path, "session_id": "enc", "mode": "markdown"})
        want = {"/sjis": "\u65e5\u672c\u8a9e", "/mislabelled": "bad \ufffd \ufffd bytes"}.get(
            path, "caf\u00e9 \u2013 na\u00efve")
        check(want in text(r), f"{path}: decoded to UTF-8", text(r)[-200:])
    c.close()

    c = McpClient(["--allow-localhost", "--max-session-tabs", "3"])
    c.call_tool("browser_open", {"url": base + "/a", "session_id": "other"})
    for i in range(6):
        r = c.call_tool("browser_open", {"url": f"{base}/a?{i}"})
    check(not r.get("isError"), "opening past the session limit still works", text(r)[:200])
    tabs = text(c.call_tool("browser_tabs", {"action": "list"}))
    ids = sorted(set(re.findall(r"\bt\d+\b", tabs)), key=lambda t: int(t[1:]))
    check(ids == ["t1", "t5", "t6", "t7"], "oldest tabs of that session are closed", tabs[:300])
    c.close()
    server.shutdown()

    print(f"\nRobustness E2E Results: {PASSED} passed, {FAILED} failed")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
