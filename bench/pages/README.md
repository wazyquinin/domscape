# Public page benchmark

| Page | DOMScape | Lightpanda | Chrome |
| --- | ---: | ---: | ---: |
| GitHub, microsoft/vscode | 13 MB, 1.2 s, 61% | 64 MB, 1.4 s, 68% | 419 MB, 1.3 s, 100% |
| Wikipedia, Web browser article | 9 MB, 1.4 s, 95% | 32 MB, 1.8 s, 99% | 352 MB, 0.9 s, 100% |
| Hacker News, Front page | 7 MB, 1.6 s, 100% | 20 MB, 1.3 s, 99% | 291 MB, 1.2 s, 100% |
| BBC News, Front page | 5 MB, 0.1 s, 93% | 143 MB, 1.9 s, 100% | 508 MB, 0.9 s, 100% |
| MDN, JavaScript Array page | 9 MB, 0.2 s, 94% | 48 MB, 0.2 s, 100% | 379 MB, 0.5 s, 100% |
| Python docs, Tutorial introduction | 11 MB, 1.2 s, 89% | 23 MB, 0.1 s, 96% | 306 MB, 0.4 s, 100% |
| NASA, Home page | 19 MB, 2.4 s, 75% | 61 MB, 1.1 s, 100% | 541 MB, 2.0 s, 100% |
| Apple, iPhone page | 29 MB, 3.5 s, 27% | 44 MB, 1.1 s, 98% | 404 MB, 1.5 s, 100% |

Each cell shows peak memory, time and the share of Chrome's visible words found. Medians of five runs, each in a new process, on a Ryzen AI 7 350 laptop, 28 December 2026: DOMScape 0.8.0, Lightpanda 1.0.11, Chrome 159. On Apple's page DOMScape left out the financing and legal notes at the bottom, which hold most of the words.

All 120 runs finished without a failure. `results.json` holds every run. Public pages change, so your numbers will differ.

## Run it

You need Linux, Node.js, Google Chrome, a Lightpanda binary and a DOMScape build.

```sh
npm install --prefix /tmp/pw --ignore-scripts playwright-core
PW=/tmp/pw/node_modules/playwright-core python3 bench/pages/run.py --lightpanda /path/to/lightpanda
```

The method is described at the top of `run.py`.
