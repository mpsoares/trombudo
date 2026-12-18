// Renders recorded terminal output (.vt files from pty-drive.py) to PNG through xterm.js in headless Chromium.
// usage: node render-vt.js <jobs.json>
// jobs.json: [{"vt": "file.vt", "cols": 120, "rows": 36, "out": "file.png", "title": "window title"}]
const fs = require('fs');
const path = require('path');
const { chromium } = require('playwright');

const xtermJs = fs.readFileSync(require.resolve('@xterm/xterm/lib/xterm.js'), 'utf8');
const xtermCss = fs.readFileSync(require.resolve('@xterm/xterm/css/xterm.css'), 'utf8');

// Palette close to the Windows Terminal "Campbell" scheme on a slate background.
const theme = {
  background: '#0f172a', foreground: '#e2e8f0', cursor: '#0f172a',
  black: '#1e293b', red: '#f87171', green: '#4ade80', yellow: '#facc15', blue: '#3b82f6', magenta: '#c084fc', cyan: '#2dd4bf', white: '#cbd5e1',
  brightBlack: '#64748b', brightRed: '#fca5a5', brightGreen: '#86efac', brightYellow: '#fde047', brightBlue: '#93c5fd', brightMagenta: '#d8b4fe', brightCyan: '#5eead4', brightWhite: '#f8fafc',
};

const page = (title) => `<!doctype html><html><head><meta charset="utf-8">
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&display=block">
<style>${xtermCss}
html,body{margin:0;background:transparent}
#win{display:inline-block;margin:24px;border-radius:10px;overflow:hidden;background:#0f172a;box-shadow:0 18px 40px rgba(2,6,23,.35),0 0 0 1px rgba(148,163,184,.25)}
#bar{height:34px;display:flex;align-items:center;gap:8px;padding:0 14px;background:#1e293b;color:#94a3b8;font:13px system-ui,sans-serif}
#bar i{width:12px;height:12px;border-radius:50%;display:inline-block}
#bar span{margin-left:10px}
#term{padding:10px 12px}
.xterm-viewport{overflow:hidden!important}
</style></head><body><div id="win"><div id="bar"><i style="background:#f87171"></i><i style="background:#facc15"></i><i style="background:#4ade80"></i><span>${title}</span></div><div id="term"></div></div>
<script>${xtermJs}</script></body></html>`;

(async () => {
  const jobs = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ deviceScaleFactor: 2, viewport: { width: 1800, height: 1400 } });
  for (const job of jobs) {
    const p = await ctx.newPage();
    await p.setContent(page(job.title || 'tromba'), { waitUntil: 'networkidle' });
    await p.evaluate(() => document.fonts.ready);
    const data = fs.readFileSync(job.vt).toString('base64');
    await p.evaluate(async ({ cols, rows, data, theme }) => {
      const term = new window.Terminal({ cols, rows, theme, fontFamily: '"JetBrains Mono", monospace', fontSize: 14, lineHeight: 1.15, allowProposedApi: true, convertEol: false, scrollback: 0 });
      term.open(document.getElementById('term'));
      const bytes = Uint8Array.from(atob(data), c => c.charCodeAt(0));
      await new Promise(r => term.write(bytes, r));
    }, { cols: job.cols, rows: job.rows, data, theme });
    if (job.showRows) {
      await p.evaluate((n) => {
        const row = document.querySelector('.xterm-rows > div');
        const t = document.getElementById('term');
        const h = row.getBoundingClientRect().height;
        t.style.height = (n * h) + 'px';
        t.style.overflow = 'hidden';
        t.style.boxSizing = 'content-box';
      }, job.showRows);
    }
    await p.waitForTimeout(150);
    fs.mkdirSync(path.dirname(job.out), { recursive: true });
    await p.locator('#win').screenshot({ path: job.out, omitBackground: true });
    await p.close();
    console.log('wrote', job.out);
  }
  await browser.close();
})().catch(e => { console.error(e); process.exit(1); });
