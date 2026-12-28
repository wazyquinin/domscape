#!/usr/bin/env python3
"""Compare DOMScape, Lightpanda and Chrome on public pages (Linux only).

  npm install --prefix /tmp/pw --ignore-scripts playwright-core
  PW=/tmp/pw/node_modules/playwright-core python3 bench/pages/run.py --lightpanda /path/to/lightpanda

Every run starts a new process. Tools run one at a time in random order. Memory is the peak PSS of all
browser processes, sampled every 50 ms. The Node.js process that drives Chrome is not counted.
Chrome's time ends when the visible text stops changing. The others end when the command finishes.
"Visible words" is the share of distinct words in Chrome's visible text that a tool also returned.
Failed runs are counted and left out of the medians.
"""
import argparse, json, os, random, re, statistics, subprocess, tempfile, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PAGES = {
    "Apple iPhone": "https://www.apple.com/iphone/",
    "BBC News": "https://www.bbc.com/news",
    "GitHub microsoft/vscode": "https://github.com/microsoft/vscode",
    "Hacker News": "https://news.ycombinator.com/",
    "MDN Array": "https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Array",
    "NASA": "https://www.nasa.gov/",
    "Python tutorial": "https://docs.python.org/3/tutorial/introduction.html",
    "Wikipedia Web browser": "https://en.wikipedia.org/wiki/Web_browser",
}


def tree(root):
    children = {}
    for d in os.listdir("/proc"):
        if d.isdigit():
            try:
                stat = Path(f"/proc/{d}/stat").read_text()
            except OSError:
                continue
            children.setdefault(int(stat.rsplit(")", 1)[1].split()[1]), []).append(int(d))
    found, queue = [], [root]
    while queue:
        pid = queue.pop()
        found.append(pid)
        queue += children.get(pid, [])
    return found


def pss_mb(root, skip_root):
    total = 0
    for pid in tree(root):
        if skip_root and pid == root:
            continue
        try:
            m = re.search(r"^Pss:\s+(\d+)", Path(f"/proc/{pid}/smaps_rollup").read_text(), re.M)
        except OSError:
            continue
        total += int(m[1]) if m else 0
    return total / 1024


def words(text):
    text = re.sub(r"\]\([^)]*\)", "]", text)  # Markdown link targets are not visible text
    return set(re.findall(r"\w{3,}", text.lower()))


def run(tool, url, args, tmp):
    out = Path(tmp) / "out.txt"
    out.write_text("")
    cmd = {
        "domscape": [args.domscape, "cli", "extract", url, "--format", "markdown", "--out", str(out)],
        "lightpanda": [args.lightpanda, "fetch", "--dump", "markdown", url],
        "chrome": ["node", str(HERE / "chrome.js"), url, args.chrome, str(out)],
    }[tool]
    env = dict(os.environ, LIGHTPANDA_DISABLE_TELEMETRY="true")
    log = Path(tmp) / "stdout.txt"
    start, peak = time.time(), 0
    with (out if tool == "lightpanda" else log).open("w") as f:
        p = subprocess.Popen(cmd, stdout=f, stderr=subprocess.DEVNULL, env=env)
        while p.poll() is None and time.time() - start < 60:
            peak = max(peak, pss_mb(p.pid, tool == "chrome"))
            time.sleep(0.05)
        if p.poll() is None:
            p.kill()
            p.wait()
    seconds = time.time() - start
    if tool == "chrome" and p.returncode == 0:
        seconds = json.loads(log.read_text())["text"] / 1000
    return {"mb": round(peak, 1), "s": round(seconds, 2), "rc": p.returncode, "text": out.read_text(errors="replace")}


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--domscape", default=str(HERE.parents[1] / "build/domscape"))
    a.add_argument("--lightpanda", required=True)
    a.add_argument("--chrome", default="/usr/bin/google-chrome")
    a.add_argument("--rounds", type=int, default=5)
    a.add_argument("--out", default="results.json")
    args = a.parse_args()
    runs = []
    with tempfile.TemporaryDirectory() as tmp:
        for n in range(args.rounds):
            for page, url in PAGES.items():
                tools = ["domscape", "lightpanda", "chrome"]
                random.shuffle(tools)
                got = {t: run(t, url, args, tmp) for t in tools}
                seen = words(got["chrome"]["text"])
                for t in tools:
                    r = got[t]
                    text = r.pop("text")
                    r["words"] = round(100 * len(seen & words(text)) / len(seen)) if seen else None
                    r["chars"] = len(text)
                    runs.append({"round": n + 1, "page": page, "tool": t, **r})
                    print(json.dumps(runs[-1]), flush=True)
    Path(args.out).write_text("[\n" + ",\n".join(json.dumps(r) for r in runs) + "\n]\n")
    print("| Page | Tool | Memory | Time | Visible words found | Failed runs |\n| --- | --- | ---: | ---: | ---: | ---: |")
    for page in PAGES:
        for tool in ("domscape", "lightpanda", "chrome"):
            r = [x for x in runs if x["page"] == page and x["tool"] == tool]
            med = lambda k: statistics.median([x[k] for x in r if x["rc"] == 0 and x[k] is not None] or [0])
            print(f"| {page} | {tool} | {med('mb'):.0f} MB | {med('s'):.1f} s | {med('words'):.0f}% | {sum(x['rc'] != 0 for x in r)} |")


if __name__ == "__main__":
    main()
