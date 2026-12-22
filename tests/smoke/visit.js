// Opens a URL in headless Chromium through roxy and prints a JSON summary.
// Usage: node visit.js <proxy-url> <page-url> <screenshot.png>
const { chromium } = require('playwright');

(async () => {
  const [proxy, url, screenshot] = process.argv.slice(2);
  const browser = await chromium.launch({ proxy: { server: proxy } });
  // roxy re-signs HTTPS with its own CA; accept it without touching the
  // system trust store.
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const page = await context.newPage();
  const summary = { finished: 0, failed: [] };
  page.on('requestfinished', () => summary.finished++);
  page.on('requestfailed', (r) => summary.failed.push(`${r.failure().errorText} ${r.url()}`));
  const res = await page.goto(url, { waitUntil: 'networkidle', timeout: 60000 });
  summary.status = res.status();
  summary.url = page.url();
  summary.title = await page.title();
  await page.screenshot({ path: screenshot });
  await browser.close();
  console.log(JSON.stringify(summary, null, 2));
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
