// Syncs Tromba CLI documentation, screenshots, sample reports, and captured `--help` output
// from `cli/` into `website/docs/cli/` and `website/docs/public/cli/` for VitePress.
// `cli/README.md` and `cli/docs/*.md` remain the single source of truth; generated outputs
// are gitignored and rebuilt automatically before `vitepress dev` / `vitepress build`.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEBSITE_DIR = path.resolve(__dirname, '..');
const REPO_ROOT = path.resolve(WEBSITE_DIR, '..');
const CLI_ROOT = path.join(REPO_ROOT, 'cli');
const CLI_SITE = path.join(CLI_ROOT, 'site');

const OUT_DOCS_DIR = path.join(WEBSITE_DIR, 'docs', 'cli');
const OUT_PUBLIC_DIR = path.join(WEBSITE_DIR, 'docs', 'public', 'cli');
const DEFAULT_HELP_CACHE = path.join(WEBSITE_DIR, '.cache', 'cli-help');

const UPSTREAM_REPO_BLOB = 'https://github.com/mpsoares/tromba/blob/main/';
const MONOREPO_CLI_BLOB = 'https://github.com/mpsoares/trombudo/blob/main/cli/';
const MONOREPO_CLI_TREE = 'https://github.com/mpsoares/trombudo/tree/main/cli/';
const LEGACY_CLI_SITE_URL = 'https://mpsoares.github.io/tromba/';

const args = process.argv.slice(2);
const argVal = (flag, fallback) => {
  const idx = args.indexOf(flag);
  return idx >= 0 && idx + 1 < args.length ? args[idx + 1] : fallback;
};

const helpDirArg = argVal('--help-dir', process.env.CLI_HELP_DIR || '');
const HELP_DIR = helpDirArg
  ? path.resolve(helpDirArg)
  : fs.existsSync(DEFAULT_HELP_CACHE)
    ? DEFAULT_HELP_CACHE
    : null;

const CLI_PAGES = [
  { slug: 'index', src: 'README.md', title: 'Tromba CLI Overview' },
  { slug: 'tutorial', src: 'docs/tutorial.md', title: 'Tutorial: First Scan to Gated Pipeline' },
  { slug: 'configuration', src: 'docs/configuration.md', title: 'Configuration' },
  { slug: 'output-formats', src: 'docs/output-formats.md', title: 'Output Formats' },
  { slug: 'licenses', src: 'docs/licenses.md', title: 'tromba licenses' },
  { slug: 'fix', src: 'docs/fix.md', title: 'tromba fix' },
  { slug: 'org', src: 'docs/org.md', title: 'tromba org' },
  { slug: 'reachability', src: 'docs/reachability.md', title: 'Reachability Analysis' },
  { slug: 'package-health', src: 'docs/package-health.md', title: 'Package Health Signals' },
  { slug: 'trivy', src: 'docs/trivy.md', title: 'Tromba vs Trivy' },
  { slug: 'azure-devops', src: 'docs/azure-devops.md', title: 'Azure DevOps Integration' },
];

const bySrc = new Map(CLI_PAGES.map((p) => [p.src, p]));

const ALLOWED_HTML_TAGS = new Set([
  'a', 'abbr', 'b', 'blockquote', 'br', 'code', 'dd', 'del', 'details', 'div', 'dl', 'dt',
  'em', 'figcaption', 'figure', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'hr', 'i', 'img', 'ins',
  'kbd', 'li', 'mark', 'ol', 'p', 'picture', 'pre', 's', 'samp', 'small', 'source', 'span',
  'strong', 'sub', 'summary', 'sup', 'table', 'tbody', 'td', 'tfoot', 'th', 'thead', 'tr',
  'u', 'ul', 'var', 'wbr', 'ScreenshotFigure',
]);

function routeForSlug(slug) {
  return slug === 'index' ? '/cli/' : `/cli/${slug}`;
}

function mapLegacyCliSitePath(relPath) {
  const [cleanPath, hash = ''] = relPath.split('#');
  const suffix = hash ? `#${hash}` : '';
  if (!cleanPath || cleanPath === 'index.html') return `/cli/${suffix}`;
  if (cleanPath === 'docs/index.html') return `/cli/${suffix}`;
  if (cleanPath === 'docs/cli.html') return `/cli/reference${suffix}`;
  if (cleanPath === 'docs/samples.html') return `/cli/samples${suffix}`;
  if (cleanPath === 'docs/pr-comment.html') return `/cli/pr-comment${suffix}`;
  if (cleanPath === 'docs/action-plan.html') return `/cli/action-plan${suffix}`;
  const docMatch = cleanPath.match(/^docs\/([a-z0-9-]+)\.html$/i);
  if (docMatch) return `/cli/${docMatch[1]}${suffix}`;
  if (cleanPath.startsWith('samples/')) return `/cli/${cleanPath}${suffix}`;
  if (cleanPath.startsWith('assets/screens/')) return `/cli/screens/${cleanPath.slice('assets/screens/'.length)}${suffix}`;
  return `/cli/${cleanPath}${suffix}`;
}

function rewriteTarget(rawHref, srcFile) {
  const href = rawHref.trim();
  if (!href || href.startsWith('#') || href.startsWith('mailto:') || href.startsWith('tel:')) {
    return { href, isStaticHtml: false };
  }

  // Legacy upstream CLI site links -> internal unified /cli/ routes
  if (href.startsWith(LEGACY_CLI_SITE_URL)) {
    const mapped = mapLegacyCliSitePath(href.slice(LEGACY_CLI_SITE_URL.length));
    return { href: mapped, isStaticHtml: mapped.startsWith('/cli/samples/') && mapped.includes('.html') };
  }

  let target = href;
  if (target.startsWith(UPSTREAM_REPO_BLOB)) {
    target = target.slice(UPSTREAM_REPO_BLOB.length);
  } else if (/^[a-z]+:/i.test(target)) {
    return { href, isStaticHtml: false };
  } else {
    target = path.posix.normalize(path.posix.join(path.posix.dirname(srcFile), target));
  }

  const [file, hash = ''] = target.split('#');
  const hashSuffix = hash ? `#${hash}` : '';

  const page = bySrc.get(file);
  if (page) {
    return { href: `${routeForSlug(page.slug)}${hashSuffix}`, isStaticHtml: false };
  }

  const sampleMd = file.match(/^site\/samples\/(pr-comment|action-plan)\.md$/);
  if (sampleMd) {
    return { href: `/cli/${sampleMd[1]}${hashSuffix}`, isStaticHtml: false };
  }

  if (file.startsWith('site/assets/screens/')) {
    const rel = file.slice('site/assets/screens/'.length);
    return { href: `/cli/screens/${rel}${hashSuffix}`, isStaticHtml: false };
  }

  if (file.startsWith('site/samples/')) {
    const rel = file.slice('site/samples/'.length);
    return { href: `/cli/samples/${rel}${hashSuffix}`, isStaticHtml: rel.endsWith('.html') };
  }

  if (file) {
    const absInCli = path.join(CLI_ROOT, file);
    if (!fs.existsSync(absInCli)) {
      throw new Error(`${srcFile}: broken relative link "${href}" (resolved to cli/${file}, which does not exist)`);
    }
    const stat = fs.statSync(absInCli);
    const base = stat.isDirectory() ? MONOREPO_CLI_TREE : MONOREPO_CLI_BLOB;
    return { href: `${base}${file}${hashSuffix}`, isStaticHtml: false };
  }

  return { href: hashSuffix || href, isStaticHtml: false };
}

function escapeVueInTextSegment(segment) {
  // Escape Mustache interpolations outside code spans
  let out = segment.replace(/\{\{/g, '&#123;&#123;').replace(/\}\}/g, '&#125;&#125;');
  // Escape angle-bracket placeholders like <path>, <token>, <rid>, <version>
  // while preserving valid HTML tags and CommonMark autolinks (<https://...>, <mailto:...>)
  out = out.replace(/<(\/?)([A-Za-z][A-Za-z0-9._-]*)([^>\n]*)>/g, (full, slash, tag, rest) => {
    if (!slash && rest.startsWith('://')) return full; // autolink e.g. <https://...>
    if (!slash && tag.toLowerCase() === 'mailto' && rest.startsWith(':')) return full;
    if (ALLOWED_HTML_TAGS.has(tag) || ALLOWED_HTML_TAGS.has(tag.toLowerCase())) return full;
    return `&lt;${slash}${tag}${rest}&gt;`;
  });
  return out;
}

function transformInlineLine(line, srcFile) {
  // Split by inline code spans so code spans are untouched
  const parts = line.split(/(`+[^`]*`+)/g);
  return parts
    .map((part, idx) => {
      if (idx % 2 === 1) return part; // inside backticks

      // Rewrite Markdown images and links: ![alt](href) and [text](href)
      let transformed = part.replace(/(!?\[[^\]]*\])\(([^)\s]+)(\s+"[^"]*")?\)/g, (full, label, href, title = '') => {
        const isImage = label.startsWith('!');
        const { href: rewritten, isStaticHtml } = rewriteTarget(href, srcFile);
        if (isImage) {
          return `${label}(${rewritten}${title})`;
        }
        if (isStaticHtml) {
          return `${label}(${rewritten}${title}){target="_blank" rel="noopener"}`;
        }
        return `${label}(${rewritten}${title})`;
      });

      transformed = escapeVueInTextSegment(transformed);
      return transformed;
    })
    .join('');
}

function transformMarkdown(raw, srcFile) {
  let content = raw.replace(/\r\n/g, '\n');

  if (srcFile === 'README.md') {
    content = content
      .replace(/^<h1>[\s\S]*?<\/h1>\s*/, '# Tromba CLI\n\n')
      .replace(/^\*\*Website, tutorial and docs:.*\n\n/m, '')
      .replace(/^\[!\[Latest release\][^\n]*\n\n/m, '');
  }

  const lines = content.split('\n');
  const out = [];
  let inFence = false;
  let fenceMarker = '';

  for (const line of lines) {
    const fenceMatch = line.match(/^(\s*)(`{3,}|~{3,})/);
    if (fenceMatch) {
      const marker = fenceMatch[2][0];
      if (!inFence) {
        inFence = true;
        fenceMarker = marker;
      } else if (marker === fenceMarker) {
        inFence = false;
        fenceMarker = '';
      }
      out.push(line);
      continue;
    }

    if (inFence) {
      out.push(line);
    } else {
      out.push(transformInlineLine(line, srcFile));
    }
  }

  return out.join('\n');
}

function extractDescription(md, fallback) {
  const withoutH1 = md.replace(/^# .+$/m, '');
  const para = withoutH1
    .split(/\n\s*\n/)
    .map((s) => s.trim())
    .find((s) => s && !/^(#|<|```|\||-|\*|:::)/.test(s));
  if (!para) return fallback;
  return para
    .replace(/[*`_]|\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/\s+/g, ' ')
    .slice(0, 180)
    .replace(/"/g, '\\"');
}

function wrapWithFrontmatter(title, description, body) {
  return `---\ntitle: "${title.replace(/"/g, '\\"')}"\ndescription: "${description.replace(/"/g, '\\"')}"\n---\n\n${body.trimStart()}`;
}

function buildReferencePage() {
  const sections = [
    ['tromba', 'tromba.txt', 'Global usage and every scan option (`tromba --help`).'],
    ['tromba fix', 'fix.txt', 'Plan, apply, and verify dependency upgrades and optional AI-assisted fixes (`tromba fix --help`).'],
    ['tromba why', 'why.txt', 'Trace every dependency path introducing a package offline (`tromba why --help`).'],
    ['tromba licenses', 'licenses.txt', 'License compliance reports, curation suggestions, and `THIRD-PARTY-NOTICES` (`tromba licenses --help`).'],
    ['tromba org', 'org.txt', 'Scan multiple repositories into one consolidated dashboard (`tromba org --help`).'],
    ['tromba audit', 'audit.txt', 'Audit recorded suppressions and license decisions offline (`tromba audit --help`).'],
    ['tromba doctor', 'doctor.txt', 'Preflight checks for manifests, config, coverage, cache, toolchains, Trivy, and endpoints (`tromba doctor --help`).'],
    ['tromba sync', 'sync.txt', 'Compare repository rules with Tromba Portal and request approvals (`tromba sync --help`).'],
    ['tromba ai-review', 'ai-review.txt', 'Submit scrubbed PR diffs to Tromba Portal for opt-in AI security review (`tromba ai-review --help`).'],
    ['tromba feeds', 'feeds.txt', 'Verify resolved versions against private Azure Artifacts feeds (`tromba feeds --help`).'],
    ['tromba cache', 'cache.txt', 'Inspect or clean the shared per-user advisory cache (`tromba cache --help`).'],
    ['tromba ado pr-comment', 'ado.txt', 'Post or update Azure DevOps PR comments and build statuses (`tromba ado pr-comment --help`).'],
  ];

  const lines = [
    '# Command Line Reference',
    '',
    'Generated directly from `--help` of the `tromba` binary built from `cli/src/Tromba.Cli`, so every flag stays in sync with the code. See the guides in the sidebar for examples in context.',
    '',
  ];

  let foundCount = 0;
  for (const [heading, file, blurb] of sections) {
    lines.push(`## \`${heading}\``, '', blurb, '');
    const fullPath = HELP_DIR ? path.join(HELP_DIR, file) : null;
    if (fullPath && fs.existsSync(fullPath)) {
      foundCount++;
      const text = fs.readFileSync(fullPath, 'utf8').replace(/\r\n/g, '\n').trimEnd();
      lines.push('```text', text, '```', '');
    } else if (helpDirArg) {
      throw new Error(`Missing required CLI help file: ${fullPath}`);
    } else {
      lines.push(
        '::: info Local build without captured CLI help',
        'Run `npm run capture-cli-help` inside `website/` (or pass `--help-dir <dir>`) to populate live `--help` output from `cli/src/Tromba.Cli`.',
        ':::',
        '',
      );
    }
  }

  return {
    content: wrapWithFrontmatter(
      'Command Line Reference',
      'Exhaustive CLI reference generated from tromba --help output across all commands.',
      lines.join('\n'),
    ),
    foundCount,
    totalCount: sections.length,
  };
}

function buildSamplesPage() {
  const md = `# Sample Reports & CLI Screenshots

Every report and screenshot below was produced by Tromba from the demo workspace in [cli/site/demo](${MONOREPO_CLI_TREE}site/demo): a small .NET + npm shop repository with deliberately outdated dependencies scanned offline against a snapshot of real [OSV](https://osv.dev) advisories.

::: tip Standalone Interactive Reports
The interactive HTML reports below open in a new tab as self-contained, offline-capable HTML files — exactly as produced by the Tromba CLI.
:::

## Sample Outputs

| Report | Produced by |
| :--- | :--- |
| [HTML remediation plan (interactive)](/cli/samples/report.html){target="_blank" rel="noopener"} | \`tromba scan . --licenses --html-interactive --format html --output report.html\` |
| [License compliance report (interactive)](/cli/samples/licenses.html){target="_blank" rel="noopener"} | \`tromba licenses . --format html --html-interactive --output licenses.html\` |
| [THIRD-PARTY-NOTICES](/cli/samples/THIRD-PARTY-NOTICES.txt){target="_blank" rel="noopener"} | \`tromba licenses . --format notices --output THIRD-PARTY-NOTICES.txt\` |
| [Suppression register (interactive)](/cli/samples/suppressions.html){target="_blank" rel="noopener"} | \`tromba scan . --html-interactive --format suppressions-html --output suppressions.html\` |
| [Organization dashboard (4 repos, 3 runs)](/cli/samples/org/index.html){target="_blank" rel="noopener"} | \`tromba org repos --output-dir org-report\` |
| [PR comment (rendered Markdown)](/cli/pr-comment) | \`--emit pr-comment=comment.md\` |
| [Action plan (rendered Markdown)](/cli/action-plan) | \`--emit action-md=plan.md\` |
| [JSON report](/cli/samples/report.json){target="_blank" rel="noopener"} | \`--emit json=report.json\` |
| [SARIF 2.1.0 report](/cli/samples/report.sarif){target="_blank" rel="noopener"} | \`--emit sarif=report.sarif\` |
| [CycloneDX 1.5 SBOM + VEX](/cli/samples/sbom.cdx.json){target="_blank" rel="noopener"} | \`--emit cyclonedx-json=sbom.cdx.json\` |

## Terminal UI & CLI Screenshots

### Results explorer

<ScreenshotFigure
  src="/cli/screens/tui-results.png"
  alt="Tromba TUI results explorer grouped by package with BLOCK badges and policy summary"
  caption="Results explorer grouped by package with BLOCK policy badges, severity chips, and fix versions."
/>

### Finding detail & dependency paths

<ScreenshotFigure
  src="/cli/screens/tui-detail.png"
  alt="Tromba TUI detail view of one advisory with CVSS vector, locations, and fix candidates"
  caption="Advisory detail view with CVSS vector, affected locations, and remediation candidates."
/>

<ScreenshotFigure
  src="/cli/screens/tui-why.png"
  alt="Tromba TUI dependency path tree showing how a transitive package enters the project"
  caption="Offline dependency path tree (tromba why) tracing how a transitive package enters the graph."
/>

### Search, licenses & compact setup

<ScreenshotFigure
  src="/cli/screens/tui-search.png"
  alt="Searching findings inside the Tromba terminal UI"
  caption="Live filtering and search across findings inside the terminal UI."
/>

<ScreenshotFigure
  src="/cli/screens/tui-licenses.png"
  alt="Tromba TUI license inventory tab grouped by policy tier"
  caption="License inventory by tier with quick curation shortcut."
/>

<ScreenshotFigure
  src="/cli/screens/tui-config.png"
  alt="Tromba TUI compact setup screen with scan profiles and detected manifests"
  caption="Compact setup screen with scan profiles and detected project manifests."
/>

<ScreenshotFigure
  src="/cli/screens/tui-help.png"
  alt="Tromba TUI keyboard shortcuts help overlay"
  caption="Keyboard shortcuts help overlay."
/>

### Plain CLI output & \`tromba fix\`

<ScreenshotFigure
  src="/cli/screens/cli-table.png"
  alt="Tromba plain CLI table output with severity counts, policy rules, coverage, and findings"
  caption="Plain CLI table output for CI pipelines with coverage and blocking policy summary."
/>

<ScreenshotFigure
  src="/cli/screens/fix-dry-run.png"
  alt="tromba fix dry-run output showing planned manifest edits and unified diff"
  caption="tromba fix dry-run showing planned Central Package Management and lockfile upgrades."
/>

### Interactive HTML reports & organization dashboard

<ScreenshotFigure
  src="/cli/screens/html-report.png"
  alt="Interactive HTML remediation plan with search, filters, KPI cards, and risk-ordered queue"
  caption="Self-contained interactive HTML remediation plan."
/>

<ScreenshotFigure
  src="/cli/screens/licenses-html.png"
  alt="Interactive HTML third-party license compliance report"
  caption="Interactive HTML third-party license compliance report."
/>

<ScreenshotFigure
  src="/cli/screens/suppressions-html.png"
  alt="Interactive HTML suppression register showing applied, expiring, expired, and unmatched rules"
  caption="Interactive HTML suppression register tracking applied, due-soon, expired, and unmatched rules."
/>

<ScreenshotFigure
  src="/cli/screens/org-dashboard.png"
  alt="Tromba org multi-repository dashboard with totals, trend chart, and shared vulnerabilities"
  caption="Multi-repository organization dashboard generated by tromba org."
/>
`;

  return wrapWithFrontmatter(
    'Sample Reports & Screenshots',
    'Real Tromba CLI reports (interactive HTML, SARIF, CycloneDX SBOM+VEX, organization dashboard) and TUI screenshots.',
    md,
  );
}

function buildSampleMarkdownPage(title, file, intro) {
  const raw = fs.readFileSync(path.join(CLI_SITE, 'samples', file), 'utf8').replace(/\r\n/g, '\n');
  const safeBody = transformMarkdown(raw, `site/samples/${file}`);
  const md = `# ${title}

${intro} [View raw Markdown](/cli/samples/${file}){target="_blank" rel="noopener"} · [Back to Sample Reports](/cli/samples)

---

${safeBody}
`;
  return wrapWithFrontmatter(title, intro, md);
}

function main() {
  if (!fs.existsSync(CLI_ROOT)) {
    throw new Error(`CLI directory not found at ${CLI_ROOT}`);
  }

  // Clean and recreate generated directories
  fs.rmSync(OUT_DOCS_DIR, { recursive: true, force: true });
  fs.rmSync(OUT_PUBLIC_DIR, { recursive: true, force: true });
  fs.mkdirSync(OUT_DOCS_DIR, { recursive: true });
  fs.mkdirSync(OUT_PUBLIC_DIR, { recursive: true });

  // 1. Copy CLI screenshots and sample reports into public/cli/
  fs.cpSync(path.join(CLI_SITE, 'assets', 'screens'), path.join(OUT_PUBLIC_DIR, 'screens'), { recursive: true });
  fs.cpSync(path.join(CLI_SITE, 'samples'), path.join(OUT_PUBLIC_DIR, 'samples'), { recursive: true });

  // 2. Transform and write CLI markdown guides
  for (const page of CLI_PAGES) {
    const srcAbs = path.join(CLI_ROOT, page.src);
    if (!fs.existsSync(srcAbs)) {
      throw new Error(`Missing CLI doc source: ${srcAbs}`);
    }
    const raw = fs.readFileSync(srcAbs, 'utf8');
    const transformed = transformMarkdown(raw, page.src);
    const description = extractDescription(transformed, `${page.title} — Tromba CLI documentation.`);
    const output = wrapWithFrontmatter(page.title, description, transformed);
    fs.writeFileSync(path.join(OUT_DOCS_DIR, `${page.slug}.md`), output, 'utf8');
  }

  // 3. Generate CLI --help reference page
  const ref = buildReferencePage();
  fs.writeFileSync(path.join(OUT_DOCS_DIR, 'reference.md'), ref.content, 'utf8');

  // 4. Generate samples showcase & rendered Markdown sample pages
  fs.writeFileSync(path.join(OUT_DOCS_DIR, 'samples.md'), buildSamplesPage(), 'utf8');
  fs.writeFileSync(
    path.join(OUT_DOCS_DIR, 'pr-comment.md'),
    buildSampleMarkdownPage(
      'Sample PR Comment',
      'pr-comment.md',
      'Rendered `pr-comment` format produced by `tromba scan --emit pr-comment=comment.md` on the demo workspace.',
    ),
    'utf8',
  );
  fs.writeFileSync(
    path.join(OUT_DOCS_DIR, 'action-plan.md'),
    buildSampleMarkdownPage(
      'Sample Action Plan',
      'action-plan.md',
      'Rendered `action-md` risk-ordered remediation plan produced by `tromba scan --emit action-md=plan.md` on the demo workspace.',
    ),
    'utf8',
  );

  console.log(
    `Synced ${CLI_PAGES.length} CLI guides, samples, screenshots, and command reference (${ref.foundCount}/${ref.totalCount} commands from --help${HELP_DIR ? ` in ${path.relative(REPO_ROOT, HELP_DIR)}` : ''}).`,
  );
}

main();
