// Screenshots self-contained HTML pages (Tromba reports) with headless Chromium.
// usage: node shoot-pages.js <jobs.json>
// jobs.json: [{"html": "report.html", "out": "report.png", "width": 1280, "height": 860}]
const fs = require('fs');
const path = require('path');
const { pathToFileURL } = require('url');
const { chromium } = require('playwright');

(async () => {
  const jobs = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
  const browser = await chromium.launch();
  for (const job of jobs) {
    const ctx = await browser.newContext({ deviceScaleFactor: 2, viewport: { width: job.width || 1280, height: job.height || 860 }, colorScheme: job.colorScheme || 'light' });
    const p = await ctx.newPage();
    await p.goto(pathToFileURL(path.resolve(job.html)).href, { waitUntil: 'load' });
    fs.mkdirSync(path.dirname(job.out), { recursive: true });
    await p.screenshot({ path: job.out, fullPage: false });
    await ctx.close();
    console.log('wrote', job.out);
  }
  await browser.close();
})().catch(e => { console.error(e); process.exit(1); });
