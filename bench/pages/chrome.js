// one cold page load; prints JSON with phase times, writes visible text
const { chromium } = require(process.env.PW);
const fs = require('fs');
(async () => {
  const [url, exe, out] = process.argv.slice(2);
  const t0 = Date.now(), at = () => Date.now() - t0, r = {};
  const b = await chromium.launch({ executablePath: exe, headless: true });
  const v = b.version().split('.')[0];
  const p = await (await b.newContext({ viewport: { width: 1280, height: 900 }, userAgent: `Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${v}.0.0.0 Safari/537.36` })).newPage();
  r.launch = at();
  let inflight = 0, reqs = 0, quiet = Date.now();
  p.on('request', () => { inflight++; reqs++; quiet = Date.now(); });
  for (const e of ['requestfinished', 'requestfailed']) p.on(e, () => { inflight--; quiet = Date.now(); });
  p.on('domcontentloaded', () => r.dcl ??= at()); p.on('load', () => r.load ??= at());
  await p.goto(url, { waitUntil: 'commit', timeout: 40000 });
  let last = '', changed = at();
  while (at() < 30000) {
    let t = last; try { t = await p.evaluate(() => document.body ? document.body.innerText : ''); } catch {}
    if (t !== last) { last = t; changed = at(); }
    if (r.dcl && at() - changed > 1000 && last.length > 200) break;   // text quiet for 1 s
    await new Promise(f => setTimeout(f, 50));
  }
  r.text = changed; r.done = at(); r.chars = last.length; r.reqs = reqs;
  fs.writeFileSync(out, last); console.log(JSON.stringify(r)); await b.close();
})().catch(e => { console.log(JSON.stringify({ err: String(e).slice(0, 200) })); process.exit(1); });
