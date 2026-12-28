"""Browser APIs that pages rely on. Every expected value is what a real browser returns."""

import http.server
import json
import subprocess
import threading
import time
import unittest

from test_e2e_mcp import BIN, McpClient

DOM = r"""<form id="f"><input name="a" value="1"><select name="s"><option value="q" selected>Q</select></form>
<div id="d" class="one two" style="color: red" data-base-path="/a" data-langs='[{"id":1}]'></div><script>
const d = document.getElementById("d"), f = document.getElementById("f");
run({
  dataset: () => [Object.keys(d.dataset), { ...d.dataset }.langs, "basePath" in d.dataset, d.dataset.none === undefined],
  datasetDelete: () => { delete d.dataset.basePath; d.dataset.newOne = 1; return d.getAttributeNames().slice(-2); },
  storage: () => { localStorage.setItem("k", "v"); localStorage.z = 1;
    const seen = [localStorage.length, localStorage.key(0), localStorage.k, "z" in localStorage, Object.keys(localStorage)];
    delete localStorage.k; return [...seen, localStorage.getItem("k")]; },
  form: () => [f.a.value, f.elements.s.value, f.elements.length, document.forms.f === f, f instanceof HTMLElement, f.nothing === undefined],
  lists: () => [d.classList[1], d.classList[5] === undefined, d.style[0], d.attributes.id.value],
  textSiblings: () => { const box = document.createElement("p"), text = new Text("b"), mark = new Comment(""); box.append(text, mark);
    text.before("a"); mark.after(document.createElement("i")); mark.replaceWith("c"); return [box.innerHTML, text.nextElementSibling.localName]; },
  escape: () => [CSS.escape("1a"), CSS.escape("-"), CSS.escape("a b\\c"), CSS.escape("\u00e9_-9")],
});
</script>"""
DOM_WANT = {
    "dataset": [["basePath", "langs"], '[{"id":1}]', True, True],
    "datasetDelete": ["data-langs", "data-new-one"],
    "storage": [2, "k", "v", True, ["k", "z"], None],
    "form": ["1", "q", 2, True, True, True],
    "lists": ["two", True, "color", "d"],
    "textSiblings": ["abc<i></i>", "i"],
    "escape": ["\\31 a", "\\-", "a\\ b\\\\c", "\u00e9_-9"],
}

NET = r"""<form id="f"><input name="a" value="1"></form><script>
const post = async (body, headers) => {
  const r = await (await fetch("/echo", { method: "POST", body, headers })).json();
  return [r.type, r.text];
};
const xhr = (url, opts = {}, stop) => new Promise((done) => {
  const x = new XMLHttpRequest(), seen = [];
  x.open("GET", url); Object.assign(x, opts);
  x.onreadystatechange = (e) => seen.push(e.target.readyState);
  for (const type of ["load", "error", "abort", "timeout"]) x["on" + type] = () => seen.push(type);
  x.onloadend = () => done([seen.join(), x.status, x]);
  x.send(); if (stop) x.abort();
});
run({
  binary: async () => [...new Uint8Array(await (await fetch("/bytes")).arrayBuffer())],
  blob: async () => { const b = await (await fetch("/bytes")).blob(); return [b.size, b.type, await b.slice(5).text()]; },
  response: async () => { const r = await fetch("/json"); return [r.type, r.redirected, (await r.clone().json()).a, await r.text()]; },
  redirect: async () => { const r = await fetch("/redirect"); return [r.redirected, new URL(r.url).pathname]; },
  postBytes: () => post(new Uint8Array([104, 0, 105])),
  postBlob: () => post(new Blob(["h", new Uint8Array([105])], { type: "x/y" })),
  postText: () => post("\u{1F600}"),
  postParams: () => post(new URLSearchParams({ a: "b c'" })),
  postJson: () => post("{}", new Headers({ "Content-Type": "application/json" })),
  postForm: async () => {
    const form = new FormData(document.getElementById("f"));
    form.append("u", new File(["hi"], "n.txt", { type: "text/plain" }));
    const [type, text] = await post(form), mark = type.split("boundary=")[1];
    return [type.split(";")[0], text.replaceAll(mark, "B")];
  },
  request: async () => { const q = new Request("/echo", { method: "POST", body: "zz" });
    return [(await (await fetch(q.clone())).json()).text, await q.text(), new URL(q.url).pathname]; },
  xhr: async () => (await xhr("/json")).slice(0, 2),
  xhrBytes: async () => (await xhr("/bytes", { responseType: "arraybuffer" }))[2].response.byteLength,
  xhrXml: async () => (await xhr("/xml"))[2].responseXML.querySelector("a").textContent,
  xhrAbort: async () => (await xhr("/slow", {}, true)).slice(0, 2),
  xhrTimeout: async () => (await xhr("/slow", { timeout: 100 })).slice(0, 2),
  abort: async () => { const c = new AbortController(); setTimeout(() => c.abort(), 50);
    try { await fetch("/slow", { signal: c.signal }); } catch (e) { return e.name; } },
  headers: () => Object.fromEntries(new Headers([["A", "1"], ["a", "2"]])),
  utf8: () => { const b = new TextEncoder().encode("\u00e9\u{1F600}"), d = new TextDecoder();
    return [b.length, d.decode(b.subarray(0, 3), { stream: true }) + "|" + d.decode(b.subarray(3)), new TextDecoder("latin1").decode(new Uint8Array([233]))]; },
});
</script>"""
NET_WANT = {
    "binary": [0, 1, 255, 254, 0, 65],
    "blob": [6, "application/octet-stream", "A"],
    "response": ["basic", False, "h\u00e9 \U0001F600", '{"a": "h\u00e9 \U0001F600"}'],
    "redirect": [True, "/json"],
    "postBytes": [None, "h\0i"],
    "postBlob": ["x/y", "hi"],
    "postText": ["text/plain;charset=UTF-8", "\U0001F600"],
    "postParams": ["application/x-www-form-urlencoded;charset=UTF-8", "a=b+c%27"],
    "postJson": ["application/json", "{}"],
    "postForm": ["multipart/form-data",
                 '--B\r\nContent-Disposition: form-data; name="a"\r\n\r\n1\r\n'
                 '--B\r\nContent-Disposition: form-data; name="u"; filename="n.txt"\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B--\r\n'],
    "request": ["zz", "zz", "/echo"],
    "xhr": ["2,3,4,load", 200],
    "xhrBytes": 6,
    "xhrXml": "hey",
    "xhrAbort": ["4,abort", 0],
    "xhrTimeout": ["4,timeout", 0],
    "abort": "AbortError",
    "headers": {"a": "1, 2"},
    "utf8": [6, "\u00e9|\U0001F600", "\u00e9"],
}

STREAMS = r"""<script>
const all = async (s) => { const out = []; for await (const x of s) out.push(x); return out; };
run({
  waits: () => { let c; const s = new ReadableStream({ start(x) { c = x; c.enqueue(1); } });
    setTimeout(() => c.enqueue(2), 30); setTimeout(() => c.close(), 60); return all(s); },
  asyncPull: () => { let i = 0; return all(new ReadableStream({ async pull(c) { await 0; if (i > 2) c.close(); else c.enqueue(i++); } })); },
  error: () => all(new ReadableStream({ pull(c) { c.error(new Error("bad")); } })).catch((e) => e.message),
  tee: () => Promise.all(ReadableStream.from(["x", "y"]).tee().map(all)),
  pipe: async () => all((await fetch("/json")).body.pipeThrough(new TextDecoderStream())
    .pipeThrough(new TransformStream({ transform(x, c) { c.enqueue(x.length); }, flush(c) { c.enqueue("end"); } }))),
  gzip: () => new Response(new Blob(["hello hello"]).stream().pipeThrough(new CompressionStream("gzip"))
    .pipeThrough(new DecompressionStream("gzip"))).text(),
  cancel: async () => { let why; const s = new ReadableStream({ cancel(x) { why = x; } }); await s.cancel("w"); return [why, (await s.getReader().read()).done]; },
  locked: () => { const s = new ReadableStream(); s.getReader(); try { s.getReader(); } catch (e) { return [s.locked, e.name]; } },
  failedWrite: () => new WritableStream({ write() { throw new Error("no"); } }).getWriter().write(1).catch((e) => e.message),
});
</script>"""
STREAMS_WANT = {
    "waits": [1, 2],
    "asyncPull": [0, 1, 2],
    "error": "bad",
    "tee": [["x", "y"], ["x", "y"]],
    "pipe": [14, "end"],
    "gzip": "hello hello",
    "cancel": ["w", True],
    "locked": [True, "TypeError"],
    "failedWrite": "no",
}

CLICKS = r"""<form id="f" action="/x"><input type="checkbox" id="c"><input type="radio" name="r" id="r1" checked><input type="radio" name="r" id="r2">
<select id="s"><option>1<option value="2">2</select><input id="n" type="number" value="5"><button id="b">Send</button><button type="reset" id="reset">R</button><button disabled id="off">Off</button></form>
<label id="l">Label<input type="checkbox" id="lc"></label><label for="c" id="lf">For</label><details id="d"><summary id="su">S</summary>x</details>
<div id="text">a<br>b <b>c</b>   d<p>e</p><script>no</script><style>no</style><span hidden>no</span><table><tr><td>1<td>2</table></div><script>
const $ = (id) => document.getElementById(id), log = [];
$("f").addEventListener("submit", (e) => { e.preventDefault(); log.push("submit " + e.submitter.id); });
$("f").addEventListener("change", (e) => log.push(e.target.id + " " + e.target.checked));
const took = (fn) => { log.length = 0; fn(); return log.slice(); };
const thrown = (fn) => { try { fn(); } catch (e) { return e.name; } };
run({
  checkbox: () => took(() => $("c").click()),
  prevented: () => { $("c").addEventListener("click", (e) => e.preventDefault(), { once: true }); return [took(() => $("c").click()), $("c").checked]; },
  radio: () => [took(() => $("r2").click()), $("r1").checked, took(() => $("r2").click())],
  label: () => { $("l").click(); return [$("lc").checked, took(() => $("lf").click())]; },
  submit: () => took(() => $("b").click()),
  disabled: () => { let n = 0; $("off").onclick = () => n++; $("off").click(); return n; },
  details: () => { $("su").click(); return $("d").open; },
  reset: () => { $("reset").click(); return [$("r1").checked, $("c").checked]; },
  select: () => { $("s").add(new Option("three", "3")); $("s").value = "3"; return [$("s").length, $("s").selectedIndex, $("s").item(1).value]; },
  number: () => { $("n").stepUp(); return [$("n").valueAsNumber, new Image(3, 4).width]; },
  innerText: () => $("text").innerText,
  badSelectors: () => ["a:visible", "li:eq(0)", "a:first", "[a!=b]", "", "a,", "p[[", "<b>", "a:not(:hidden)"].map((s) => thrown(() => document.querySelector(s))),
  goodSelectors: () => ["a:hover", "p::before", "a:not(.x, #y)", "div:has(> b)", "li:nth-child(2n + 1 of .x)", "a[href^='x' i]", "#\\31 a", "*|a", ":is(a,b) > c ~ d + e", "[data-a]"].filter((s) => thrown(() => $("d").matches(s))),
  fileReader: () => new Promise((r) => { const f = new FileReader(); f.onload = () => r(f.result); f.readAsDataURL(new Blob(["hi"], { type: "text/plain" })); }),
  patched: () => { const proto = EventTarget.prototype, real = proto.addEventListener; let n = 0;
    proto.addEventListener = function (...a) { n++; return real.apply(this, a); };
    for (const t of [$("c"), document, window, new EventTarget()]) t.addEventListener("x", () => {});
    proto.addEventListener = real; return n; },
  history: async () => { const seen = [], wait = () => new Promise((r) => setTimeout(r, 20));
    addEventListener("popstate", (e) => seen.push([location.pathname + location.hash, e.state]));
    history.pushState(1, "", "/one"); history.pushState(2, "", "/two"); history.back(); await wait();
    location.href = "#top"; await wait(); history.go(-2); await wait();
    return [seen, history.length, history.state]; },
  manyFrames: () => new Promise((done) => { let n = 0, last = 0, ordered = true;
    const step = (at) => { ordered = ordered && at >= last; last = at; if (++n < 31) requestAnimationFrame(step); else done([n, ordered]); };
    requestAnimationFrame(step); }),
  foreignHistory: () => { const other = location.origin.replace("127.0.0.1", "localhost") + "/x", was = location.href;
    const names = [() => history.pushState(1, "", other), () => history.replaceState(1, "", other)].map(thrown);
    try { __aib_replace_url_state(other); } catch {}
    const base = document.head.appendChild(document.createElement("base")); base.href = other;
    names.push(thrown(() => history.pushState(1, "", "y"))); base.remove();
    return [names, location.href === was]; },
  importInScript: () => import("/module.js").then((m) => m.default),
  importInFunction: () => new Function("return import('/module.js')")().then((m) => m.default),
});
</script>"""
CLICKS_WANT = {
    "checkbox": ["c true"],
    "prevented": [[], True],
    "radio": [["r2 true"], False, []],
    "label": [True, ["c false"]],
    "submit": ["submit b"],
    "disabled": 0,
    "details": True,
    "reset": [True, False],
    "select": [3, 2, "2"],
    "number": [6, 3],
    "innerText": "a\nb c d\n\ne\n\n1\t2",
    "badSelectors": ["SyntaxError"] * 9,
    "goodSelectors": [],
    "fileReader": "data:text/plain;base64,aGk=",
    "patched": 4,
    "history": [[["/one", 1], ["/one#top", None], ["/clicks", None]], 3, None],
    "manyFrames": [31, True],
    "foreignHistory": [["SecurityError"] * 3, True],
    "importInScript": 7,
    "importInFunction": 7,
}

# Each click is made by an agent, on the element itself or on something inside it.
TARGETS = b"""<!doctype html><title>clicks</title><p id="p">start</p><a id="hash" href="#/page">hash</a>
<a id="script" href="javascript:void(document.getElementById('p').textContent='script ran')">js</a>
<a href="/landed"><span id="in-link">inner</span></a><details><summary id="summary">more</summary><p>inside details</p></details>
<label id="label">Accept<input type="checkbox" id="c"></label><a href="/json" onclick="return false"><span id="cancelled">no</span></a>
<form action="/landed"><button><i id="in-submit">send</i></button></form>
<button onclick="document.querySelector('a[href*=landed]').click()"><b id="by-script">go</b></button>
<script>const say = (t) => { document.getElementById("p").textContent = t; };
addEventListener("hashchange", () => say("hash " + location.hash));
document.getElementById("c").onchange = (e) => say("checked " + e.target.checked);</script>"""

BASE = b"""<!doctype html><title>base</title><base href="/app/"><link rel="stylesheet" href="site.css">
<p class="gone">hidden by site.css</p><p id="p">no script</p><a id="link" href="landed">link</a>
<form action="landed"><button id="send">send</button></form><script src="main.js"></script>
<script type="module">import value from "./module.js"; const r = await fetch("data.json");
document.getElementById("p").textContent += ` ${value} ${await r.text()} ${document.baseURI.endsWith("/app/")} ${document.getElementById("link").href.endsWith("/app/landed")}`;</script>"""
BASE_FILES = {"site.css": (b".gone { display: none }", "text/css"), "landed": (b"<p>landed in app</p>", "text/html"),
              "main.js": (b"document.getElementById('p').textContent = 'main ran'", "text/javascript"),
              "module.js": (b"export default 7", "text/javascript"), "data.json": (b"[1]", "application/json")}

# Sections that load only when they come into view, one screen below another.
POLLING = b"""<!doctype html><title>polling</title><p id="p">early</p><script>
(function poll() { setTimeout(poll, 50); })();
setTimeout(() => { document.getElementById("p").textContent = "late text"; }, 800);
</script>"""

SLOW_FADE = b"""<!doctype html><title>slow fade</title><p id="p" style="opacity: 0">faded in slowly</p><script>
let frame = 0;
requestAnimationFrame(function step() {
  for (const start = performance.now(); performance.now() - start < 20;);
  if (++frame < 40) requestAnimationFrame(step);
  else document.getElementById("p").style.opacity = 1;
});
</script>"""

LAZY = b"""<!doctype html><title>lazy</title><style>.gap { height: 1500px } #fade { opacity: 0 }</style>
<p id="count">seen 0</p><div class="gap"></div><div id="one" style="height:200px"></div><div class="gap"></div>
<section id="fade">faded in</section><div class="gap"></div><ul id="feed"></ul><div id="end"></div>
<script>let seen = 0, rows = 0, scrolls = 0;
const one = new IntersectionObserver((es) => { for (const e of es) if (e.isIntersecting) {
  one.unobserve(e.target); e.target.textContent = "section one"; document.getElementById("count").textContent = "seen " + ++seen; } }, { threshold: 0.5 });
one.observe(document.getElementById("one"));
const never = new IntersectionObserver((es) => { if (es.some((e) => e.isIntersecting)) document.title = "disconnected"; });
never.observe(document.getElementById("one")); never.disconnect();
new IntersectionObserver((es) => { for (const e of es) if (e.isIntersecting) e.target.style.opacity = 1; }).observe(document.getElementById("fade"));
new IntersectionObserver((es) => { for (const e of es) if (e.isIntersecting && rows < 3) {
  const li = document.createElement("li"); li.style.height = "900px"; li.textContent = "row " + ++rows; document.getElementById("feed").append(li); } }).observe(document.getElementById("end"));
addEventListener("scroll", () => scrolls++);</script>"""

RUN = b"""<!doctype html><meta charset="utf-8"><script>
async function run(tests) {
  for (const [name, test] of Object.entries(tests)) {
    let value;
    try { value = await Promise.race([test(), new Promise((r) => setTimeout(() => r("no answer"), 1500))]); }
    catch (e) { value = "threw " + e; }
    console.log("RESULT " + JSON.stringify([name, value]));
  }
}</script>"""
PAGES = {"/dom": DOM, "/net": NET, "/streams": STREAMS, "/clicks": CLICKS}


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, body, kind="text/html; charset=utf-8", status=200, headers=()):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        try:
            self.wfile.write(body)
        except BrokenPipeError:
            pass

    def do_GET(self):
        if self.path in PAGES:
            self.reply(RUN + PAGES[self.path].encode())
        elif self.path == "/deep/er/base":
            self.reply(BASE)
        elif self.path.startswith("/app/"):
            self.reply(*BASE_FILES[self.path[5:].split("?")[0]])
        elif self.path == "/targets":
            self.reply(TARGETS)
        elif self.path == "/polling":
            self.reply(POLLING)
        elif self.path == "/slow-fade":
            self.reply(SLOW_FADE)
        elif self.path == "/lazy":
            self.reply(LAZY)
        elif self.path.startswith("/landed"):
            self.reply(b"<p>landed page</p>")
        elif self.path == "/module.js":
            self.reply(b"export default 7", "text/javascript")
        elif self.path == "/bytes":
            self.reply(bytes([0, 1, 255, 254, 0, 65]), "application/octet-stream")
        elif self.path == "/redirect":
            self.reply(b"", status=302, headers=[("Location", "/json")])
        elif self.path == "/xml":
            self.reply(b"<r><a>hey</a></r>", "application/xml")
        elif self.path == "/slow":
            time.sleep(2)
            self.reply(b"late", "text/plain")
        else:
            self.reply('{"a": "h\u00e9 \U0001F600"}'.encode(), "application/json")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.reply(json.dumps({"type": self.headers.get("Content-Type"), "text": body.decode()}).encode(),
                   "application/json")


class WebApis(unittest.TestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.server.daemon_threads = True
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def results(self, path):
        url = f"http://127.0.0.1:{self.server.server_port}{path}"
        r = subprocess.run([BIN, "cli", "extract", url, "--format", "console", "--allow-localhost"],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return dict(json.loads(line[7:]) for line in r.stdout.splitlines() if line.startswith("RESULT "))

    def test_dom_objects(self):
        self.assertEqual(self.results("/dom"), DOM_WANT)

    def test_fetch_and_xhr(self):
        self.assertEqual(self.results("/net"), NET_WANT)

    def test_streams(self):
        self.assertEqual(self.results("/streams"), STREAMS_WANT)

    def test_clicks_from_scripts(self):
        self.assertEqual(self.results("/clicks"), CLICKS_WANT)

    def test_clicks_from_an_agent(self):
        client = McpClient(["--allow-localhost"])
        self.addCleanup(client.close)
        url = f"http://127.0.0.1:{self.server.server_port}/targets"
        for target, shown in (("hash", "hash #/page"), ("script", "script ran"), ("in-link", "landed page"),
                              ("summary", "inside details"), ("label", "checked true"), ("cancelled", "start"),
                              ("in-submit", "landed page"), ("by-script", "landed page")):
            with self.subTest(target):
                tab = client.call_tool("browser_open", {"url": url})["meta"]["tab_id"]
                r = client.call_tool("browser_act", {"tab_id": tab, "action": "click", "selector": "#" + target})
                self.assertFalse(r.get("isError"), r)
                r = client.call_tool("browser_extract", {"tab_id": tab, "format": "markdown"})
                self.assertIn(shown, r["content"][0]["text"])
                client.call_tool("browser_tabs", {"action": "close", "tab_id": tab})

    def test_scrolling_loads_sections(self):
        client = McpClient(["--allow-localhost"])
        self.addCleanup(client.close)
        url = f"http://127.0.0.1:{self.server.server_port}/lazy"
        tab = client.call_tool("browser_open", {"url": url})["meta"]["tab_id"]

        def text():
            return client.call_tool("browser_extract", {"tab_id": tab, "format": "markdown"})["content"][0]["text"]

        def scroll(direction):
            r = client.call_tool("browser_act", {"tab_id": tab, "action": "scroll", "direction": direction})
            self.assertFalse(r.get("isError"), r)
            return r["meta"]["details"]

        before = text()
        for hidden in ("section one", "faded in", "row 1"):
            self.assertNotIn(hidden, before)
        down = [scroll("down") for _ in range(2)]
        self.assertEqual([d["at_bottom"] for d in down], [False, False])
        self.assertGreater(down[1]["scroll_y"], down[0]["scroll_y"])
        shown = text()
        self.assertIn("section one", shown)
        self.assertNotIn("faded in", shown)
        self.assertNotIn("row 1", shown)

        end = scroll("bottom")
        self.assertTrue(end["at_bottom"], end)
        shown = text()
        for loaded in ("faded in", "row 1", "row 2", "row 3", "seen 1"):
            self.assertIn(loaded, shown)
        self.assertEqual(scroll("top")["scroll_y"], 0)
        scroll("down"), scroll("down")
        self.assertIn("seen 1", text())
        r = client.call_tool("browser_eval", {"tab_id": tab, "expression": "[scrolls > 3, document.title, document.documentElement.scrollTop === scrollY]"})
        self.assertIn('[true,"lazy",true]', r["content"][0]["text"].replace(" ", ""))
        r = client.call_tool("browser_act", {"tab_id": tab, "action": "scroll", "direction": "sideways"})
        self.assertTrue(r.get("isError"), r)

    def test_polling_page_settles(self):
        client = McpClient(["--allow-localhost"])
        self.addCleanup(client.close)
        start = time.monotonic()
        r = client.call_tool("browser_open", {"url": f"http://127.0.0.1:{self.server.server_port}/polling"})
        took = time.monotonic() - start
        r = client.call_tool("browser_extract", {"tab_id": r["meta"]["tab_id"], "format": "markdown"})
        self.assertIn("late text", r["content"][0]["text"])
        self.assertLess(took, 4)  # the settle limit is 5 s

    def test_slow_fade_finishes(self):
        client = McpClient(["--allow-localhost"])
        self.addCleanup(client.close)
        r = client.call_tool("browser_open", {"url": f"http://127.0.0.1:{self.server.server_port}/slow-fade"})
        r = client.call_tool("browser_extract", {"tab_id": r["meta"]["tab_id"], "format": "markdown"})
        self.assertIn("faded in slowly", r["content"][0]["text"])

    def test_base_href(self):
        client = McpClient(["--allow-localhost"])
        self.addCleanup(client.close)
        url = f"http://127.0.0.1:{self.server.server_port}/deep/er/base"
        for target in ("link", "send"):
            tab = client.call_tool("browser_open", {"url": url})["meta"]["tab_id"]
            text = client.call_tool("browser_extract", {"tab_id": tab, "format": "markdown"})["content"][0]["text"]
            self.assertIn("main ran 7 [1] true true", text)
            self.assertNotIn("hidden by", text)
            client.call_tool("browser_act", {"tab_id": tab, "action": "click", "selector": "#" + target})
            text = client.call_tool("browser_extract", {"tab_id": tab, "format": "markdown"})["content"][0]["text"]
            self.assertIn("landed in app", text)


if __name__ == "__main__":
    unittest.main()
