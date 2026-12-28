# Public page benchmark

| Page | DOMScape | Lightpanda | Chrome |
| --- | ---: | ---: | ---: |
| GitHub, microsoft/vscode | 13 MB, 2.2 s, 61% | 89 MB, 3.0 s, 70% | 404 MB, 2.9 s, 100% |
| Wikipedia, Web browser article | 11 MB, 1.8 s, 95% | 32 MB, 1.9 s, 99% | 339 MB, 2.2 s, 100% |
| Hacker News, Front page | 7 MB, 1.7 s, 100% | 20 MB, 1.6 s, 99% | 281 MB, 1.3 s, 100% |
| BBC News, Front page | 5 MB, 0.9 s, 92% | 85 MB, 2.9 s, 100% | 354 MB, 0.7 s, 100% |
| MDN, JavaScript Array page | 8 MB, 2.3 s, 94% | 52 MB, 1.4 s, 100% | 374 MB, 1.2 s, 100% |
| Python docs, Tutorial introduction | 11 MB, 3.1 s, 89% | 24 MB, 1.2 s, 96% | 302 MB, 1.1 s, 100% |
| NASA, Home page | 19 MB, 4.6 s, 76% | 60 MB, 4.1 s, 100% | 415 MB, 2.3 s, 100% |
| Apple, iPhone page | 28 MB, 4.9 s, 47% | 48 MB, 2.0 s, 99% | 399 MB, 3.0 s, 100% |

Each cell shows peak memory, time and the share of Chrome's visible words found. Medians of five runs, each in a new process, on a Ryzen AI 7 350 laptop, 28 December 2026: DOMScape 0.8.0, Lightpanda 1.0.11, Chrome 159. The connection was slow during this run, so most times are longer than on a fast one. On Apple's page DOMScape shortened the financing and legal notes at the bottom, which hold most of the words.

All 120 runs finished without a failure. `results.json` holds every run. Public pages change, so your numbers will differ.

## Run it

You need Linux, Node.js, Google Chrome, a Lightpanda binary and a DOMScape build.

```sh
npm install --prefix /tmp/pw --ignore-scripts playwright-core
PW=/tmp/pw/node_modules/playwright-core python3 bench/pages/run.py --lightpanda /path/to/lightpanda
```

The method is described at the top of `run.py`.
