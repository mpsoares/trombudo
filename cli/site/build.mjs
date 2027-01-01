// Builds the Tromba site into site/_site (or --out <dir>).
//   landing page   site/src/index.html
//   docs           README.md (overview) + docs/*.md, rendered with marked; links rewritten to the site
//   CLI reference  --help output captured from the real binary (--help-dir <dir>, see .github/workflows/pages.yml)
//   samples        site/samples (real reports produced by site/capture/capture.sh)
// The build fails on broken internal links and anchors.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Marked } from 'marked';

const SITE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.dirname(SITE);
const REPO_URL = 'https://github.com/mpsoares/tromba';
const BLOB = `${REPO_URL}/blob/main/`;
const SITE_URL = 'https://mpsoares.github.io/tromba/';

const args = process.argv.slice(2);
const arg = (name, fallback) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : fallback; };
const OUT = path.resolve(arg('--out', path.join(SITE, '_site')));
const HELP_DIR = arg('--help-dir', null);

// Navigation. `src` is relative to the repository root; `slug` is the output file under docs/.
const NAV = [
  { group: 'Start here', items: [
    { slug: 'index', src: 'README.md', title: 'Overview' },
    { slug: 'tutorial', src: 'docs/tutorial.md', title: 'Tutorial' },
  ] },
  { group: 'Guides', items: [
    { slug: 'configuration', src: 'docs/configuration.md' },
    { slug: 'output-formats', src: 'docs/output-formats.md' },
    { slug: 'licenses', src: 'docs/licenses.md', title: 'tromba licenses' },
    { slug: 'fix', src: 'docs/fix.md', title: 'tromba fix' },
    { slug: 'org', src: 'docs/org.md', title: 'tromba org' },
    { slug: 'reachability', src: 'docs/reachability.md' },
    { slug: 'package-health', src: 'docs/package-health.md' },
    { slug: 'trivy', src: 'docs/trivy.md', title: 'Tromba vs Trivy' },
    { slug: 'azure-devops', src: 'docs/azure-devops.md', title: 'Azure DevOps' },
  ] },
  { group: 'Reference', items: [
    { slug: 'cli', generated: 'cli', title: 'Command line' },
    { slug: 'samples', generated: 'samples', title: 'Sample reports' },
  ] },
];
const PAGES = NAV.flatMap(g => g.items);
const bySrc = new Map(PAGES.filter(p => p.src).map(p => [p.src, p]));

// ---------- helpers ----------
const esc = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const slugify = s => s.toLowerCase().replace(/<[^>]+>/g, '').replace(/&[a-z]+;/g, '').replace(/[^\p{L}\p{N}\s-]/gu, '').trim().replace(/\s/g, '-');
const read = p => fs.readFileSync(path.join(REPO, p), 'utf8');
const write = (rel, content) => { const f = path.join(OUT, rel); fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, content); };
const copyDir = (from, to) => fs.cpSync(from, path.join(OUT, to), { recursive: true });

// Rewrites a link found in repository file `srcFile` so it works on the site, from a page at docs/<slug>.html.
function rewriteHref(href, srcFile) {
  if (/^(mailto:|#)/.test(href)) return href;
  let target = href;
  if (target.startsWith(SITE_URL)) return '../' + target.slice(SITE_URL.length);
  if (target.startsWith(BLOB)) target = target.slice(BLOB.length);
  else if (/^[a-z]+:/i.test(target)) return href; // other absolute URL
  else target = path.posix.normalize(path.posix.join(path.posix.dirname(srcFile), target));
  const [file, hash = ''] = target.split('#');
  const page = bySrc.get(file);
  if (page) return `${page.slug}.html${hash ? '#' + hash : ''}`;
  const sampleMd = file.match(/^site\/samples\/(pr-comment|action-plan)\.md$/);
  if (sampleMd) return `${sampleMd[1]}.html`;
  if (/^site\/(assets|samples)\//.test(file)) return '../' + file.slice('site/'.length) + (hash ? '#' + hash : '');
  // Any other repository path becomes a GitHub link, which the site link check cannot see: verify it here.
  if (file && !fs.existsSync(path.join(REPO, file))) throw new Error(`${srcFile}: link ${href} -> ${file} does not exist in the repository`);
  return BLOB + file + (hash ? '#' + hash : '');
}

function makeMarked(srcFile, headings) {
  const m = new Marked({ gfm: true });
  const seen = new Map();
  m.use({
    renderer: {
      heading({ tokens, depth }) {
        const text = this.parser.parseInline(tokens);
        let id = slugify(text) || 'section';
        const n = seen.get(id) || 0; seen.set(id, n + 1); if (n) id += '-' + n;
        if (depth === 2 || depth === 3) headings.push({ depth, id, text: text.replace(/<[^>]+>/g, '') });
        const anchor = depth > 1 ? `<a class="anchor" href="#${id}" aria-label="Link to this section">#</a>` : '';
        return `<h${depth} id="${id}">${text}${anchor}</h${depth}>\n`;
      },
      link({ href, title, tokens }) {
        const text = this.parser.parseInline(tokens);
        const h = rewriteHref(href, srcFile);
        const ext = /^https?:/.test(h) ? ' rel="noopener"' : '';
        return `<a href="${esc(h)}"${title ? ` title="${esc(title)}"` : ''}${ext}>${text}</a>`;
      },
      image({ href, title, text }) {
        const src = rewriteHref(href, srcFile);
        // Images must be served by the site: a GitHub blob URL is an HTML page, not an image.
        if (src.startsWith(BLOB)) throw new Error(`${srcFile}: image ${href} is not under site/assets (resolved to ${src})`);
        return `<img src="${esc(src)}" alt="${esc(text)}"${title ? ` title="${esc(title)}"` : ''} loading="lazy">`;
      },
    },
  });
  return m;
}

// ---------- layout ----------
function topbar(root, current) {
  const link = (href, label, key) => `<a href="${root}${href}"${current === key ? ' aria-current="page"' : ''}>${label}</a>`;
  return `<header class="topbar"><div class="inner">
<a class="brand" href="${root}index.html"><img src="${root}assets/brand/tromba-icon.svg" alt="" width="32" height="32">Tromba</a>
<button class="menu-toggle" aria-label="Menu" onclick="document.querySelectorAll('.topbar nav, .sidebar').forEach(e => e.classList.toggle('open'))">Menu</button>
<nav>${link('index.html#features', 'Features', 'features')}${link('docs/tutorial.html', 'Tutorial', 'tutorial')}${link('docs/index.html', 'Docs', 'docs')}${link('docs/samples.html', 'Samples', 'samples')}<a href="${REPO_URL}/releases">Download</a><a href="${REPO_URL}">GitHub</a></nav>
</div></header>`;
}

function shell({ title, description, root, current, body }) {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title>
<meta name="description" content="${esc(description)}">
<meta property="og:title" content="${esc(title)}">
<meta property="og:description" content="${esc(description)}">
<meta property="og:image" content="https://mpsoares.github.io/tromba/assets/brand/tromba-icon-512.png">
<meta name="theme-color" content="#0f172a">
<link rel="icon" href="${root}assets/brand/favicon.ico" sizes="any">
<link rel="icon" href="${root}assets/brand/tromba-icon.svg" type="image/svg+xml">
<link rel="stylesheet" href="${root}assets/style.css">
</head>
<body>
${topbar(root, current)}
${body}
<footer class="site"><div class="inner">
<span>Tromba CLI is and will remain MIT licensed. Optional web portal: <a href="https://tromba.dev/docs/editions-and-roadmap">Trombudo</a> (Self-Hosted MIT, Cloud &amp; Enterprise roadmap). Advisory data in the samples comes from <a href="https://osv.dev">OSV</a> (GitHub Advisory Database, CC-BY 4.0).</span>
<a href="${REPO_URL}">Source</a><a href="${REPO_URL}/releases">Releases</a><a href="${REPO_URL}/issues">Issues</a>
</div></footer>
<script src="${root}assets/site.js" defer></script>
</body>
</html>
`;
}

function sidebar(currentSlug) {
  return `<aside class="sidebar">${NAV.map(g => `<h4>${esc(g.group)}</h4><ul>${g.items.map(p =>
    `<li><a href="${p.slug}.html"${p.slug === currentSlug ? ' aria-current="page"' : ''}>${esc(p.navTitle)}</a></li>`).join('')}</ul>`).join('')}</aside>`;
}

function docPage(page, html, headings) {
  const i = PAGES.indexOf(page);
  const prev = PAGES[i - 1], next = PAGES[i + 1];
  const toc = headings.filter(h => h.depth === 2);
  const pager = `<nav class="pager">${prev ? `<a href="${prev.slug}.html"><small>Previous</small>${esc(prev.navTitle)}</a>` : '<span></span>'}${next ? `<a class="next" href="${next.slug}.html"><small>Next</small>${esc(next.navTitle)}</a>` : '<span></span>'}</nav>`;
  const edit = page.src ? `<p class="edit"><a href="${REPO_URL}/edit/main/${page.src}">Edit this page on GitHub</a></p>` : '';
  const body = `<div class="docs">${sidebar(page.slug)}<main class="doc">${html}${edit}${pager}</main>${toc.length > 1
    ? `<aside class="toc"><h4>On this page</h4><ul>${toc.map(h => `<li><a href="#${h.id}">${esc(h.text)}</a></li>`).join('')}</ul></aside>` : '<span></span>'}</div>`;
  return shell({ title: `${page.navTitle} · Tromba`, description: page.description || 'Tromba documentation', root: '../', current: page.slug === 'samples' ? 'samples' : page.slug === 'tutorial' ? 'tutorial' : 'docs', body });
}

// ---------- markdown pages ----------
function firstParagraph(md) {
  const p = md.split(/\n\s*\n/).map(s => s.trim()).find(s => s && !/^(#|<|```|\||-|\*)/.test(s));
  return p ? p.replace(/[*`_]|\[([^\]]*)\]\([^)]*\)/g, '$1').replace(/\s+/g, ' ').slice(0, 200) : '';
}

function renderMarkdownPage(page) {
  let md = read(page.src);
  if (page.src === 'README.md') {
    md = md.replace(/^<h1>[\s\S]*?<\/h1>\s*/, '# Tromba\n\n') // picture header -> plain title
      .replace(/^\*\*Website, tutorial and docs:.*\n\n/m, ''); // the site link, on the site itself
  }
  const h1 = md.match(/^# (.+)$/m);
  page.navTitle = page.title || (h1 ? h1[1].replace(/`/g, '') : page.slug);
  page.description = firstParagraph(md.replace(/^# .+$/m, ''));
  const headings = [];
  const html = makeMarked(page.src, headings).parse(md);
  return docPage(page, html, headings);
}

// ---------- generated pages ----------
function cliPage(page) {
  page.navTitle = page.title;
  page.description = 'Tromba command line reference, generated from the built binary.';
  const sections = [
    ['tromba', 'tromba.txt', 'Global usage and every scan option (`tromba --help`).'],
    ['tromba fix', 'fix.txt', 'Plan and apply upgrades (`tromba fix --help`).'],
    ['tromba why', 'why.txt', 'Trace every dependency path introducing a package (`tromba why --help`).'],
    ['tromba licenses', 'licenses.txt', 'License compliance reports, curation suggestions and THIRD-PARTY-NOTICES (`tromba licenses --help`).'],
    ['tromba org', 'org.txt', 'Scan many repositories into one dashboard (`tromba org --help`).'],
    ['tromba doctor', 'doctor.txt', 'Check repository, configuration, inventory coverage, baseline, cache, toolchains, Trivy, and opt-in network reachability (`tromba doctor --help`).'],
    ['tromba ado pr-comment', 'ado.txt', 'Azure DevOps PR comment and status (`tromba ado pr-comment --help`).'],
  ];
  const headings = [];
  const m = makeMarked('docs/cli.md', headings);
  let md = '# Command line\n\nGenerated from `--help` of the binary built from `main`, so it always matches the code. Guides explain the options in context; this page is the exhaustive list.\n\n';
  for (const [name, file, blurb] of sections) {
    const f = HELP_DIR && path.join(HELP_DIR, file);
    if (!f || !fs.existsSync(f)) {
      if (HELP_DIR) throw new Error(`missing help text ${f}`);
      md += `## ${name}\n\n${blurb}\n\n_Help text not available in this local build (pass --help-dir)._\n\n`;
      continue;
    }
    md += `## ${name}\n\n${blurb}\n\n\`\`\`text\n${fs.readFileSync(f, 'utf8').replace(/\r/g, '').trimEnd()}\n\`\`\`\n\n`;
  }
  return docPage(page, m.parse(md), headings);
}

function samplesPage(page) {
  page.navTitle = page.title;
  page.description = 'Real Tromba reports produced from the demo workspace.';
  const headings = [];
  const m = makeMarked('docs/samples.md', headings);
  const md = `# Sample reports

Every report here was produced by Tromba from the demo workspace in [site/demo](${BLOB}site/demo): a small .NET + npm "shop" repository with deliberately old dependencies, scanned offline against a snapshot of real [OSV](https://osv.dev) advisories. [site/capture/capture.sh](${BLOB}site/capture/capture.sh) regenerates all of them, and every screenshot on this site, in one run.

| Report | Produced by |
| --- | --- |
| <a href="../samples/report.html">HTML remediation plan (interactive)</a> | \`tromba scan . --licenses --html-interactive --format html --output report.html\` |
| <a href="../samples/licenses.html">License compliance report (interactive)</a> | \`tromba licenses . --format html --html-interactive --output licenses.html\` |
| <a href="../samples/THIRD-PARTY-NOTICES.txt">THIRD-PARTY-NOTICES</a> | \`tromba licenses . --format notices --output THIRD-PARTY-NOTICES.txt\` |
| <a href="../samples/suppressions.html">Suppression register (interactive)</a> | \`tromba scan . --html-interactive --format suppressions-html --output suppressions.html\` |
| <a href="../samples/org/index.html">Organization dashboard</a> (4 repositories, 3 runs) | \`tromba org repos --output-dir org-report\` |
| <a href="pr-comment.html">PR comment</a> | \`--emit pr-comment=comment.md\` |
| <a href="action-plan.html">Action plan (Markdown)</a> | \`--emit action-md=plan.md\` |
| <a href="../samples/report.json">JSON report</a> | \`--emit json=report.json\` |
| <a href="../samples/report.sarif">SARIF</a> | \`--emit sarif=report.sarif\` |
| <a href="../samples/sbom.cdx.json">CycloneDX 1.5 SBOM + VEX</a> | \`--emit cyclonedx-json=sbom.cdx.json\` |

## Screenshots

### Terminal UI: results explorer

![Results explorer grouped by package with BLOCK badges and policy summary](../site/assets/screens/tui-results.png)

### Terminal UI: finding detail and dependency paths

![Detail view of one advisory](../site/assets/screens/tui-detail.png)

![Dependency path tree (why)](../site/assets/screens/tui-why.png)

### Terminal UI: search and licenses

![Searching findings](../site/assets/screens/tui-search.png)

![Licenses tab](../site/assets/screens/tui-licenses.png)

### Terminal UI: compact setup and keys

![Compact configuration screen](../site/assets/screens/tui-config.png)

![Help overlay](../site/assets/screens/tui-help.png)

### CLI table

![CLI table output](../site/assets/screens/cli-table.png)

### tromba fix

![Dry-run diff](../site/assets/screens/fix-dry-run.png)

### Interactive HTML reports and organization dashboard

![Interactive HTML remediation plan](../site/assets/screens/html-report.png)

![Interactive HTML license compliance report](../site/assets/screens/licenses-html.png)

![Interactive HTML suppression register](../site/assets/screens/suppressions-html.png)

![Organization dashboard](../site/assets/screens/org-dashboard.png)
`;
  return docPage(page, m.parse(md), headings);
}

// Markdown samples (pr-comment, action plan) rendered as standalone doc pages outside the nav.
function sampleMarkdownPage(slug, title, file, intro) {
  const page = { slug, navTitle: title, description: intro };
  const headings = [];
  const raw = fs.readFileSync(path.join(SITE, 'samples', file), 'utf8');
  const html = `<h1>${esc(title)}</h1><p>${esc(intro)} <a href="../samples/${file}">Raw Markdown</a>.</p><hr>` + makeMarked('docs/samples.md', headings).parse(raw);
  const body = `<div class="docs">${sidebar('samples')}<main class="doc">${html}<nav class="pager"><a href="samples.html"><small>Back to</small>Sample reports</a><span></span></nav></main><span></span></div>`;
  return shell({ title: `${title} · Tromba`, description: intro, root: '../', current: 'samples', body });
}

// ---------- link check ----------
function checkLinks() {
  const files = [];
  const walk = d => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const f = path.join(d, e.name); if (e.isDirectory()) walk(f); else files.push(f); } };
  walk(OUT);
  const ids = new Map();
  const htmlFiles = files.filter(f => f.endsWith('.html') && !f.includes(`${path.sep}samples${path.sep}`));
  for (const f of htmlFiles) ids.set(f, new Set([...fs.readFileSync(f, 'utf8').matchAll(/\sid="([^"]+)"/g)].map(x => x[1])));
  const errors = [];
  for (const f of htmlFiles) {
    for (const [, attr, url] of fs.readFileSync(f, 'utf8').matchAll(/\s(href|src)="([^"]+)"/g)) {
      if (/^([a-z]+:|\/\/)/i.test(url)) continue;
      const [p, hash] = url.replace(/&amp;/g, '&').split('#');
      const target = p ? path.resolve(path.dirname(f), p) : f;
      if (!fs.existsSync(target)) { errors.push(`${path.relative(OUT, f)}: ${attr} ${url} -> missing file`); continue; }
      if (hash && ids.has(target) && !ids.get(target).has(hash)) errors.push(`${path.relative(OUT, f)}: ${url} -> missing anchor`);
    }
  }
  if (errors.length) { console.error(errors.join('\n')); throw new Error(`${errors.length} broken link(s)`); }
}

// ---------- build ----------
fs.rmSync(OUT, { recursive: true, force: true });
fs.mkdirSync(OUT, { recursive: true });
copyDir(path.join(REPO, 'assets/brand'), 'assets/brand');
copyDir(path.join(SITE, 'assets/screens'), 'assets/screens');
copyDir(path.join(SITE, 'samples'), 'samples');
fs.copyFileSync(path.join(SITE, 'src/style.css'), path.join(OUT, 'assets/style.css'));
fs.copyFileSync(path.join(SITE, 'src/site.js'), path.join(OUT, 'assets/site.js'));
write('.nojekyll', '');

for (const page of PAGES) {
  if (page.src) page.navTitle = page.title || (read(page.src).match(/^# (.+)$/m)?.[1].replace(/`/g, '') ?? page.slug);
  else page.navTitle = page.title;
}
for (const page of PAGES) {
  const html = page.generated === 'cli' ? cliPage(page) : page.generated === 'samples' ? samplesPage(page) : renderMarkdownPage(page);
  write(`docs/${page.slug}.html`, html);
}
write('docs/pr-comment.html', sampleMarkdownPage('pr-comment', 'Sample PR comment', 'pr-comment.md', 'The pr-comment format as it renders in a pull request thread (here without a baseline, so every finding counts as existing).'));
write('docs/action-plan.html', sampleMarkdownPage('action-plan', 'Sample action plan', 'action-plan.md', 'The action-md remediation plan for the demo workspace.'));

const landing = fs.readFileSync(path.join(SITE, 'src/index.html'), 'utf8');
write('index.html', shell({
  title: 'Tromba: dependency vulnerability scanner for NuGet and npm',
  description: 'Tromba scans NuGet and npm (pnpm, Yarn) dependencies for known vulnerabilities on Windows and Linux. CI gate, terminal UI, remediation plans, automatic fixes and an organization dashboard.',
  root: '', current: 'home', body: landing,
}));

checkLinks();
console.log(`site built: ${path.relative(process.cwd(), OUT) || OUT}`);
