// Attach to a preloaded page, then use the client's own page API.
const assert = require('assert');
const [client, ws, expected, mode, base] = process.argv.slice(2);

// What a script does on a real site: open, read, type, submit, go back, click below the fold.
async function useSite(context, playwright) {
  const page = await context.newPage();
  page.setDefaultTimeout(6000);
  const follow = (act) => Promise.all([page.waitForNavigation(), act()]);
  assert.equal((await page.goto(base + '/shop')).status(), 200);
  assert.deepEqual(await page.$$eval('li', items => items.map(i => i.textContent)), ['One', 'Two']);
  await page.click('#add');
  await page.waitForSelector('#late');
  await page.click('#q');
  await page.keyboard.type('usb hub');
  await follow(() => page.keyboard.press('Enter'));
  assert.equal(page.url(), base + '/find?q=usb+hub');
  await page.goBack();
  assert.equal(await page.title(), 'Shop');
  assert.equal(await page.evaluate(() => scrollY), 0);
  await follow(() => page.click('#below'));
  assert.equal(await page.title(), 'Next');
  await page.goto(base + '/shop');
  assert.equal(await page.evaluate(() => scrollY), 0);
  await page.setContent('<h2>Inline</h2>');
  assert.equal(await page.$eval('h2', e => e.textContent), 'Inline');
  if (playwright) await context.addCookies([{ name: 'a', value: '1', url: base }]);
  else await page.setCookie({ name: 'a', value: '1', url: base });
  const cookies = playwright ? await context.cookies() : await page.cookies(base);
  assert.deepEqual(cookies.map(c => c.name + c.value), ['a1']);
  await page.close();
}

async function run() {
  if (client === 'Playwright') {
    const { chromium } = require('playwright-core');
    const browser = await chromium.connectOverCDP(ws, { timeout: 6000, noDefaults: mode === 'cdp' });
    try {
      const context = browser.contexts()[0];
      const page = context.pages()[0];
      if (mode === 'cdp') {
        const session = await context.newCDPSession(page);
        const { result } = await session.send('Runtime.evaluate', { expression: 'document.title', returnByValue: true });
        if (result.value !== expected) throw Error('wrong CDP title');
      } else {
        if (await page.evaluate('document.title') !== expected) throw Error('wrong title');
        await useSite(context, true);
      }
    } finally {
      await browser.close();
    }
  } else {
    const puppeteer = require('puppeteer-core');
    if (mode === 'cdp') {
      const transport = await puppeteer.BrowserWebSocketTransport.create(ws);
      const connection = new puppeteer.Connection(ws, transport, 0, 6000);
      try {
        const { targetInfos } = await connection.send('Target.getTargets');
        const session = await connection.createSession(targetInfos.find(t => t.type === 'page'));
        const { result } = await session.send('Runtime.evaluate', { expression: 'document.title', returnByValue: true });
        if (result.value !== expected) throw Error('wrong CDP title');
      } finally {
        connection.dispose();
      }
      return;
    }
    const browser = await puppeteer.connect({ browserWSEndpoint: ws, protocolTimeout: 6000 });
    try {
      const [page] = await browser.pages();
      if (await page.evaluate('document.title') !== expected) throw Error('wrong title');
      await useSite(browser, false);
    } finally {
      await browser.disconnect();
    }
  }
}
run().then(() => process.exit(0), e => { console.error(e.message); process.exit(1); });
