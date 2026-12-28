#!/usr/bin/env python3
"""A slow page in one session must not delay other sessions; one session stays in order."""
import http.server, json, os, sys, threading, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_e2e_mcp import McpClient

SLOW = 4.0
PAGES = {
    "/fast": "<p>fast page</p>",
    "/slow": "<p>slow page</p>",
    "/js": '<p id="s"></p><script>function f(n){return n?f(n-1)+1:0}'
           'document.getElementById("s").textContent="depth="+f(50)</script>',
    "/slowscript": '<p id="s">before</p><script src="/slow.js"></script>',
}


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        path = self.path.split("?")[0]
        if path.startswith("/slow") and path != "/slowscript":
            time.sleep(SLOW)
        if path == "/slow.js":
            ctype, body = "application/javascript", "document.getElementById('s').textContent='after'"
        else:
            ctype, body = "text/html", "<html><body>" + PAGES.get(path, "ok")
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class Client(McpClient):
    """McpClient that can have several calls in flight."""

    def __init__(self, args):
        super().__init__(args)
        self.replies = {}
        self.order = []

    def send(self, name, **arguments):
        req_id, self._id = self._id, self._id + 1
        self.write({"jsonrpc": "2.0", "id": req_id, "method": "tools/call",
                    "params": {"name": name, "arguments": arguments}})
        return req_id

    def write(self, payload):
        self.proc.stdin.write(json.dumps(payload) + "\n")
        self.proc.stdin.flush()

    def wait(self, req_id):
        while req_id not in self.replies:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError("MCP server exited")
            msg = json.loads(line)
            self.replies[msg["id"]] = msg
            self.order.append(msg["id"])
        return self.replies[req_id]["result"]


def text(result):
    return result["content"][0]["text"]


def main():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"
    results = []

    def check(name, cond, info=""):
        results.append(bool(cond))
        print(f"  {'PASS' if cond else 'FAIL'}: {name}" + ("" if cond else f" ({info})"))

    # --log-requests reads engine stats after each call, which must not wait for a busy tab.
    c = Client(["--allow-localhost", "--log-requests"])
    threading.Thread(target=lambda: [None for _ in c.proc.stderr], daemon=True).start()

    def quick(name, **arguments):
        start = time.monotonic()
        r = c.wait(c.send(name, **arguments))
        return r, time.monotonic() - start

    first = c.wait(c.send("browser_open", url=base + "/fast", session_id="a"))
    tab = "t1"
    check("first tab opened", "t1" in text(first), text(first)[:200])

    slow = c.send("browser_open", url=base + "/slow", session_id="a", tab_id=tab)
    queued = c.send("browser_snapshot", tab_id=tab)  # names only the tab: same session
    time.sleep(0.3)
    r, took = quick("browser_open", url=base + "/js", session_id="b")
    check("another session opens a page during a slow reload", "depth=50" in text(r) and took < SLOW / 2,
          f"{took:.1f}s {text(r)[:200]}")
    r, took = quick("browser_open", url=base + "/fast")
    check("so does the default session", "fast page" in text(r) and took < SLOW / 2, f"{took:.1f}s")
    r = c.wait(queued)
    check("a call for the busy session waits and sees the new page", "slow page" in text(r), text(r)[:200])
    check("and replies after the slow call", c.order.index(slow) < c.order.index(queued), c.order)

    slow = c.send("browser_open", url=base + "/slowscript", session_id="a")
    time.sleep(0.3)
    r, took = quick("browser_open", url=base + "/js", session_id="b")
    check("a slow external script does not delay another session's JavaScript",
          "depth=50" in text(r) and took < SLOW / 2, f"{took:.1f}s")
    check("and the slow script still runs", "after" in text(c.wait(slow)), text(c.wait(slow))[:200])

    slow = c.send("browser_open", url=base + "/slow", session_id="a")
    c.write({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": slow}})
    r, _ = quick("browser_open", url=base + "/fast", session_id="a")
    check("the session works after cancelling its slow call", "fast page" in text(r), text(r)[:200])
    check("cancelled call gets no reply", slow not in c.replies)

    ids = []
    for i in range(24):
        ids.append(c.send("browser_open", url=base + "/js", session_id=f"s{i % 12}"))
    check("24 overlapping JavaScript pages across 12 sessions", all(["depth=50" in text(c.wait(i)) for i in ids]))
    ids = [c.send("browser_tabs", action="close_session", session_id=f"s{i}") for i in range(12)]
    ids += [c.send("browser_tabs", action="list") for _ in range(4)]
    check("sessions close while tabs are listed", all([not c.wait(i).get("isError") for i in ids]))

    last = c.send("browser_open", url=base + "/slow", session_id="z")
    c.proc.stdin.close()
    check("a call in flight is answered when stdin closes", "slow page" in text(c.wait(last)))
    check("server exits cleanly", c.proc.wait(timeout=10) == 0, c.proc.returncode)

    srv.shutdown()
    print(f"{sum(results)} passed, {len(results) - sum(results)} failed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
