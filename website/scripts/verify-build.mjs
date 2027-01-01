import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DIST_DIR = path.resolve(__dirname, '../docs/.vitepress/dist');
const DOCS_DIR = path.resolve(__dirname, '../docs');
const rawBase = process.env.SITE_BASE || '/';
const BASE = rawBase.startsWith('/') ? (rawBase.endsWith('/') ? rawBase : `${rawBase}/`) : `/${rawBase}/`;

async function walk(dir) {
  const entries = await fs.readdir(dir, { withFileTypes: true });
  const files = [];
  for (const e of entries) {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) {
      files.push(...(await walk(full)));
    } else {
      files.push(full);
    }
  }
  return files;
}

async function exists(p) {
  try {
    await fs.access(p);
    return true;
  } catch {
    return false;
  }
}

async function resolveInternalTarget(urlPath) {
  let clean = urlPath.split('#')[0].split('?')[0];
  if (!clean) return true;
  if (BASE !== '/' && clean.startsWith(BASE)) {
    clean = '/' + clean.slice(BASE.length);
  }
  const rel = clean.replace(/^\/+/, '');
  const candidates = [
    path.join(DIST_DIR, rel),
    path.join(DIST_DIR, rel, 'index.html'),
    path.join(DIST_DIR, `${rel}.html`),
  ];
  for (const c of candidates) {
    if (await exists(c)) return true;
  }
  return false;
}

async function main() {
  if (!(await exists(DIST_DIR))) {
    throw new Error(`Build output directory not found: ${DIST_DIR}`);
  }

  const distFiles = await walk(DIST_DIR);
  const sampleHtmlDirSegment = `${path.sep}cli${path.sep}samples${path.sep}`;
  const htmlFiles = distFiles.filter((f) => f.endsWith('.html') && !f.includes(sampleHtmlDirSegment));
  const textFiles = distFiles.filter((f) => /\.(html|js|css|xml|json|txt)$/i.test(f));

  const errors = [];

  // 1. Check all built HTML href/src internal targets and images
  const attrRegex = /\b(?:href|src)="([^"]+)"/g;
  for (const file of htmlFiles) {
    const content = await fs.readFile(file, 'utf8');
    let match;
    while ((match = attrRegex.exec(content)) !== null) {
      const target = match[1];
      if (
        !target ||
        target.startsWith('http://') ||
        target.startsWith('https://') ||
        target.startsWith('mailto:') ||
        target.startsWith('tel:') ||
        target.startsWith('#') ||
        target.startsWith('data:')
      ) {
        continue;
      }
      if (target.startsWith('/')) {
        const ok = await resolveInternalTarget(target);
        if (!ok) {
          errors.push(`Broken internal link/asset in ${path.relative(DIST_DIR, file)}: ${target}`);
        }
      }
    }
  }

  // 2. Check all screenshot & CLI screen references in markdown & Vue components actually exist in dist/
  const sourceFiles = (await walk(DOCS_DIR)).filter(
    (f) => !f.includes('.vitepress' + path.sep + 'dist') && !f.includes('.vitepress' + path.sep + 'cache') && /\.(md|vue)$/i.test(f),
  );
  const screenshotRegex = /\/(screenshots|cli\/screens)\/([A-Za-z0-9._-]+\.(?:png|webp|jpg|jpeg))/g;
  const referencedScreenshots = new Set();
  for (const file of sourceFiles) {
    const content = await fs.readFile(file, 'utf8');
    let m;
    while ((m = screenshotRegex.exec(content)) !== null) {
      const folder = m[1];
      const name = m[2];
      referencedScreenshots.add(`${folder}/${name}`);
      const builtPath = path.join(DIST_DIR, ...folder.split('/'), name);
      if (!(await exists(builtPath))) {
        errors.push(`Missing screenshot in dist (${folder}/${name}) referenced by ${path.relative(DOCS_DIR, file)}`);
      }
    }
  }

  // 3. Hygiene checks across all built text files & markdown sources:
  //    - Zero iAS-UAT references
  //    - Zero personal @gmail.com addresses
  //    - Zero non-placeholder live tokens (tbg_ or trmb_ without demo_placeholder)
  const forbiddenPatterns = [
    { name: 'iAS-UAT reference', regex: /iAS-UAT/i },
    { name: 'personal gmail address', regex: /[A-Za-z0-9._%+-]+@gmail\.com/i },
    { name: 'live badge token', regex: /tbg_(?!demo_placeholder)[A-Za-z0-9_-]{12,}/ },
    { name: 'live api key', regex: /trmb_(?!demo_placeholder)[A-Za-z0-9_-]{12,}/ },
    { name: 'local dev-admin email', regex: /dev-(?:admin|appsec|appsecauditor|license|licenseauditor|dev)@local/i },
  ];

  for (const file of [...textFiles, ...sourceFiles]) {
    const content = await fs.readFile(file, 'utf8');
    for (const rule of forbiddenPatterns) {
      if (rule.regex.test(content)) {
        errors.push(`Hygiene violation (${rule.name}) in ${path.relative(path.resolve(__dirname, '..'), file)}`);
      }
    }
  }

  if (errors.length > 0) {
    console.error(`Build verification FAILED with ${errors.length} issue(s):`);
    for (const err of errors) console.error(`  - ${err}`);
    process.exit(1);
  }

  console.log(
    `Build verification PASSED (base=${BASE}): ${htmlFiles.length} HTML pages checked, ${referencedScreenshots.size} screenshots verified, 0 broken links, 0 hygiene issues.`,
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
