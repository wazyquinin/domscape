#!/usr/bin/env python3
"""E2E MCP test suite for 100% Chrome-free from-scratch AI-native browser engine."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import urllib.request

from test_local_server import start_servers

VERSION = json.loads((Path(__file__).resolve().parents[1] / "plugin/plugin.json").read_text())["version"]
BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "build", "domscape")


class McpClient:
    def __init__(self, extra_args=None):
        self.proc = subprocess.Popen(
            [BIN, "mcp"] + (extra_args or []),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self._id = 1

    def rpc(self, method, params=None):
        req_id = self._id
        self._id += 1
        payload = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params
        self.proc.stdin.write(json.dumps(payload) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError(f"MCP EOF on {method}; stderr={self.proc.stderr.read()}")
        return json.loads(line)

    def notify(self, method, params=None):
        payload = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        self.proc.stdin.write(json.dumps(payload) + "\n")
        self.proc.stdin.flush()

    def call_tool(self, name, arguments):
        r = self.rpc("tools/call", {"name": name, "arguments": arguments})
        assert "result" in r, f"RPC error for {name}: {r}"
        return r["result"]

    def close(self):
        try:
            self.proc.stdin.close()
        except Exception:
            pass
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        finally:
            self.proc.stdout.close()
            self.proc.stderr.close()


def find_ref(text, label_substr):
    for line in text.splitlines():
        if label_substr.lower() in line.lower():
            m = re.search(r"@e(\d+)", line)
            if m:
                return f"@e{m.group(1)}"
    return None


def chrome_proc_count():
    try:
        out = subprocess.check_output(["pgrep", "-f", "[d]omscape-vis-"], text=True)
        return len(out.splitlines())
    except subprocess.CalledProcessError:
        return 0


def main():
    main_srv, mp, iframe_srv, ip = start_servers()
    base = f"http://127.0.0.1:{mp}"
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

    print("=== 1. Native Static, Forms, Cookies & Light JS ===")
    client = McpClient(["--allow-localhost"])
    try:
        init = client.rpc("initialize", {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "1.0"},
        })
        check(init["result"]["serverInfo"]["name"] == "domscape" and
              init["result"]["serverInfo"]["version"] == VERSION,
              f"MCP initialize domscape v{VERSION}")
        client.notify("notifications/initialized")
        tl = client.rpc("tools/list")
        check(len(tl["result"]["tools"]) == 8, "MCP exposes 8 tools")
        check("prompts" in init["result"].get("capabilities", {}), "MCP advertises prompts capability")
        pl = client.rpc("prompts/list")
        check(len(pl["result"]["prompts"]) == 5, "MCP exposes 5 prompts")
        psys = client.rpc("prompts/get", {"name": "domscape_system", "arguments": {"mode": "general"}})
        psys_txt = psys["result"]["messages"][0]["content"]["text"]
        check("untrusted_web_content" in psys_txt and "WebAssembly" in psys_txt and "ask the user" in psys_txt,
              "MCP prompts/get domscape_system includes security, limitations, and ask-user fallback rules")
        pres = client.rpc("prompts/get", {"name": "deep_research", "arguments": {"topic": "C++23 modules"}})
        check("C++23 modules" in pres["result"]["messages"][0]["content"]["text"],
              "MCP prompts/get deep_research substitutes topic")
        punk = client.rpc("prompts/get", {"name": "unknown_prompt"})
        check(punk.get("error", {}).get("code") == -32602, "MCP prompts/get unknown returns -32602")

        r_static = client.call_tool("browser_open", {"url": f"{base}/static"})
        stxt = r_static["content"][0]["text"]
        smeta = r_static["meta"]
        check(smeta["tier_used"] == "native", "static runs native")
        check(smeta["elapsed_ms"] < 15.0, f"static latency < 15ms ({smeta['elapsed_ms']:.1f}ms)")
        check("DO NOT SHOW THIS HIDDEN TEXT" not in stxt, "CSS display:none pruned")
        raw_tok = smeta["raw_html_bytes"] / 4.0
        snap_sav = 100.0 * (1.0 - smeta["est_tokens"] / raw_tok)
        check(snap_sav > 85.0, f"interactive snapshot token savings > 85% ({snap_sav:.1f}%)")

        r_md = client.call_tool("browser_extract", {"tab_id": smeta["tab_id"], "format": "markdown"})
        md_sav = 100.0 * (1.0 - r_md["meta"]["est_tokens"] / raw_tok)
        check("# Designing Zero-Pixel Browsers" in r_md["content"][0]["text"] and md_sav > 95.0,
              f"Readability markdown token savings > 95% ({md_sav:.1f}%)")

        # Login form POST + redirect + HttpOnly cookie
        r_login = client.call_tool("browser_open", {"url": f"{base}/login", "session_id": "auth_s"})
        ltab, ltxt = r_login["meta"]["tab_id"], r_login["content"][0]["text"]
        client.call_tool("browser_act", {"tab_id": ltab, "action": "type", "ref": find_ref(ltxt, "Username"), "value": "alice"})
        client.call_tool("browser_act", {"tab_id": ltab, "action": "type", "ref": find_ref(ltxt, "Password"), "value": "pw"})
        r_dash = client.call_tool("browser_act", {"tab_id": ltab, "action": "click", "ref": find_ref(ltxt, "Log in")})
        check("Welcome, alice" in r_dash["content"][0]["text"], "form POST + redirect + CookieJar auth")

        # Light JS
        r_js = client.call_tool("browser_open", {"url": f"{base}/light-js"})
        jtab, jtxt = r_js["meta"]["tab_id"], r_js["content"][0]["text"]
        r_inc = client.call_tool("browser_act", {"tab_id": jtab, "action": "click", "ref": find_ref(jtxt, "Increment")})
        check("1" in r_inc["content"][0]["text"], "light JS click updates counter", r_inc["content"][0]["text"])
        r_tog = client.call_tool("browser_act", {"tab_id": jtab, "action": "click", "ref": find_ref(jtxt, "Details")})
        check("Hidden panel revealed" in r_tog["content"][0]["text"], "light JS toggle reveals hidden panel")

        print("\n=== 2. Brutal /heavy-spa (100% Native — ZERO CHROME!) ===")
        r_spa = client.call_tool("browser_open", {"url": f"{base}/heavy-spa", "session_id": "spa_s"})
        htxt = r_spa["content"][0]["text"]
        hmeta = r_spa["meta"]
        htab = hmeta["tab_id"]
        check(hmeta["tier_used"] == "native", "heavy-spa runs 100% NATIVE (zero Chrome)")
        check("Hydrated OK" in htxt and "Alpha, Beta" in htxt,
              "top-level await fetch() + delayed hydration settled natively", htxt)
        check("CSS HIDDEN MUST NOT APPEAR" not in htxt, "external CSS display:none !important pruned")

        srv_stats = json.loads(urllib.request.urlopen(f"{base}/stats").read().decode())
        check(srv_stats["css_hits"] >= 1, "external CSS loaded for visibility/occlusion", str(srv_stats))
        check(srv_stats["img_hits"] == 0, "Image blocked natively (0 hits)", str(srv_stats))
        check(srv_stats["font_hits"] == 0, "Font blocked natively (0 hits)", str(srv_stats))

        # Modal occlusion check
        bg_ref = find_ref(htxt, "Background Action")
        acc_ref = find_ref(htxt, "Accept")
        check(bg_ref is not None and acc_ref is not None, "modal & bg refs extracted", htxt)
        r_occ = client.call_tool("browser_act", {"tab_id": htab, "action": "click", "ref": bg_ref})
        check(r_occ.get("isError") and r_occ["meta"].get("error_code") == "occluded",
              "zero-pixel StyleEngine detects modal occlusion", str(r_occ))

        r_acc = client.call_tool("browser_act", {"tab_id": htab, "action": "click", "ref": acc_ref})
        check(not r_acc.get("isError"), "modal dismissed", str(r_acc))
        s2txt = client.call_tool("browser_snapshot", {"tab_id": htab})["content"][0]["text"]
        r_bg = client.call_tool("browser_act", {"tab_id": htab, "action": "click", "ref": find_ref(s2txt, "Background Action")})
        check("Background Clicked!" in r_bg["content"][0]["text"],
              "background button clicked after modal dismissed", r_bg["content"][0]["text"])

        # Trusted controlled input
        r_type = client.call_tool("browser_act", {"tab_id": htab, "action": "type", "ref": find_ref(s2txt, "Project name"), "value": "NativeApp"})
        check("Preview: NativeApp" in r_type["content"][0]["text"],
              "e.isTrusted=true fires controlled input", r_type["content"][0]["text"])
        s3txt = client.call_tool("browser_snapshot", {"tab_id": htab})["content"][0]["text"]
        r_sub = client.call_tool("browser_act", {"tab_id": htab, "action": "click", "ref": find_ref(s3txt, "Create Project")})
        check("Created: NativeApp" in r_sub["content"][0]["text"],
              "enabled submit button creates project", r_sub["content"][0]["text"])

        # Shadow DOM button
        sh_ref = find_ref(s3txt, "Shadow Action Button")
        check(sh_ref is not None and "[shadow]" in s3txt, "Shadow DOM button extracted with [shadow]", s3txt)
        if sh_ref:
            r_sh = client.call_tool("browser_act", {"tab_id": htab, "action": "click", "ref": sh_ref})
            check("Shadow Clicked OK!" in r_sh["content"][0]["text"], "Shadow DOM button click executed")

        # Cross-port iframe button
        if_ref = find_ref(s3txt, "Approve inside iframe")
        check(if_ref is not None and "[iframe]" in s3txt, "native iframe button extracted with [iframe]", s3txt)
        if if_ref:
            r_if = client.call_tool("browser_act", {"tab_id": htab, "action": "click", "ref": if_ref})
            check("Iframe Approved!" in r_if["content"][0]["text"], "native iframe button click executed")

        # JS alert dialog
        r_al = client.call_tool("browser_act", {"tab_id": htab, "action": "click", "ref": find_ref(s3txt, "Trigger Alert")})
        dlgs = r_al["meta"].get("dialogs", [])
        check(len(dlgs) >= 1 and "Hello from SPA alert" in dlgs[0]["message"], "alert captured natively", str(dlgs))

        # target=_blank popup tab
        r_pop = client.call_tool("browser_act", {"tab_id": htab, "action": "click", "ref": find_ref(s3txt, "Open Popup Tab")})
        pop_tid = r_pop["meta"].get("opened_tab_id", "")
        check(bool(pop_tid), f"target=_blank popup opened natively ({pop_tid})")
        if pop_tid:
            ptxt = client.call_tool("browser_snapshot", {"tab_id": pop_tid})["content"][0]["text"]
            check("Popup Window Loaded" in ptxt, "popup tab readable")

        # Cookie continuity inside session
        client.call_tool("browser_act", {"tab_id": htab, "action": "click", "ref": find_ref(s3txt, "Set SPA Auth Cookie")})
        r_ck = client.call_tool("browser_open", {"url": f"{base}/auth-check", "session_id": "spa_s"})
        check("verified_native_spa" in r_ck["content"][0]["text"], "SPA cookie persists in session CookieJar")

        print("\n=== 3. /esm-app (ImportMap + Multi-File ESM + CustomElement + MutationObserver) ===")
        r_esm = client.call_tool("browser_open", {"url": f"{base}/esm-app"})
        etxt = r_esm["content"][0]["text"]
        etab = r_esm["meta"]["tab_id"]
        check("ESM Graph Loaded OK" in etxt, "importmap + multi-file ESM graph loaded", etxt)
        ce_btn = find_ref(etxt, "Component +1")
        check(ce_btn is not None, "Custom Element Shadow DOM button extracted", etxt)
        if ce_btn:
            r_ce = client.call_tool("browser_act", {"tab_id": etab, "action": "click", "ref": ce_btn})
            check("Observed count=1" in r_ce["content"][0]["text"],
                  "Custom Element click updated Shadow DOM & triggered MutationObserver", r_ce["content"][0]["text"])

        print("\n=== 4. /vdom-spa (MessageChannel + DocumentFragment + pushState + Async Search) ===")
        r_vd = client.call_tool("browser_open", {"url": f"{base}/vdom-spa"})
        vtxt = r_vd["content"][0]["text"]
        vtab = r_vd["meta"]["tab_id"]
        check("Result: VectorDB" in vtxt, "MessageChannel + DocumentFragment initial render", vtxt)
        r_srch = client.call_tool("browser_act", {"tab_id": vtab, "action": "type", "ref": find_ref(vtxt, "Filter modules"), "value": "Quick"})
        srch_diff = r_srch["content"][0]["text"]
        srch_snap = client.call_tool("browser_snapshot", {"tab_id": vtab})["content"][0]["text"]
        check('- paragraph "Result: VectorDB"' in srch_diff and "QuickJS Runtime" in srch_snap and "VectorDB" not in srch_snap,
              "debounced async fetch search settled & diffed", srch_diff + "\n" + srch_snap)
        r_set = client.call_tool("browser_act", {"tab_id": vtab, "action": "click", "ref": find_ref(vtxt, "Settings Tab")})
        check("Settings Pane Loaded via MessageChannel" in r_set["content"][0]["text"],
              "pushState tab switch rendered via MessageChannel", r_set["content"][0]["text"])

        print("\n=== 5. 50-Tab Mixed Concurrent Fleet RAM Benchmark ===")
        routes = ["/static", "/light-js", "/heavy-spa", "/esm-app", "/vdom-spa"]
        for i in range(40):
            client.call_tool("browser_open", {
                "url": f"{base}{routes[i % len(routes)]}",
                "session_id": f"fleet_{i}",
            })
        st = client.call_tool("browser_tabs", {"action": "list"})["meta"]["stats"]
        rss_mb = st["self_rss_kb"] / 1024.0
        check(st["total_tabs"] >= 45, f"50-tab-class fleet live ({st['total_tabs']} tabs)")
        check(rss_mb < 120.0, f"Mixed fleet RSS < 120 MB ({rss_mb:.1f} MB for {st['total_tabs']} tabs, {st['js_active_tabs']} active JS runtimes, {st['iframe_count']} iframes!)")
        check(chrome_proc_count() == 0, "ZERO Chrome processes spawned across entire suite!")
        print(f"  BENCH: {st['total_tabs']} mixed tabs (static={st['static_tabs']}, js={st['js_active_tabs']}, iframes={st['iframe_count']}, blocked_assets={st['blocked_assets_count']}) => RSS={rss_mb:.1f} MB (Chrome=0 MB!)")

        print("\n=== 6. Security / SSRF Enforcement ===")
        p_sec = McpClient([])
        p_sec.rpc("initialize", {"protocolVersion": "2024-11-05"})
        sec1 = p_sec.call_tool("browser_open", {"url": "http://169.254.169.254/latest/meta-data/"})
        sec2 = p_sec.call_tool("browser_open", {"url": "file:///etc/passwd"})
        check(sec1.get("isError", False), "SSRF blocks cloud metadata URL")
        check(sec2.get("isError", False), "SSRF blocks file:// URL")
        p_sec.close()
    finally:
        client.close()
        main_srv.shutdown()
        iframe_srv.shutdown()

    print(f"\nE2E Results: {passed} passed, {failed} failed")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
