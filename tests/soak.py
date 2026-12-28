"""Exercise one long-lived MCP process against a strictly local mixed workload."""
import argparse
import http.server
import json
import threading
import time

from test_e2e_mcp import McpClient
from test_e2e_regressions import Fixture


def run(seconds, interval, max_mb):
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{server.server_port}"
        client = McpClient(["--allow-localhost", "--max-tabs", "4", "--max-sessions", "4",
                            "--max-rss-mb", str(max_mb)])

        def call(name, **args):
            reply = client.call_tool(name, args)
            if reply.get("isError"):
                raise RuntimeError(reply["content"][0]["text"][:200])
            return reply["meta"]

        start = time.monotonic()
        cycles = peak = 0
        try:
            while time.monotonic() - start < seconds:
                sid = f"cycle-{cycles}"
                call("browser_open", url=base + "/spa/demo", js_mode="always", session_id=sid)
                urls = [base + f"/spa/{n}" for n in range(4)]
                batch = call("browser_tabs", action="research", urls=urls, session_id=sid,
                             format="markdown", hybrid=True, keep_tabs=False)
                if batch["hybrid_hydrated_count"] != len(urls) or batch["urls_succeeded"] != len(urls):
                    raise RuntimeError("incomplete hybrid batch")
                call("browser_tabs", action="close_session", session_id=sid)
                stats = call("browser_tabs", action="list")["stats"]
                peak = max(peak, stats["self_rss_kb"])
                if stats["total_tabs"] or peak > max_mb * 1024:
                    raise RuntimeError(f"resource budget exceeded {stats}")
                cycles += 1
                if cycles % 300 == 0:
                    print(json.dumps(dict(cycles=cycles, peak_idle_rss_kb=peak)), flush=True)
                time.sleep(interval)
        finally:
            client.close()
            server.shutdown()
        print(json.dumps(dict(cycles=cycles, peak_idle_rss_kb=peak, seconds=time.monotonic() - start)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument("--interval", type=float, default=1)
    parser.add_argument("--max-mb", type=int, default=256)
    args = parser.parse_args()
    run(args.seconds, args.interval, args.max_mb)
