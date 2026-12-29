import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const OUT_DIR = path.resolve(__dirname, '../docs/public/screenshots');
const BASE_URL = (process.env.TROMBA_CAPTURE_URL || 'http://127.0.0.1:5173').replace(/\/+$/, '');

async function apiGet(endpoint, extraHeaders = {}) {
  const res = await fetch(`${BASE_URL}${endpoint}`, {
    headers: { 'X-Dev-Role': 'Admin', ...extraHeaders },
  });
  if (!res.ok) {
    throw new Error(`GET ${endpoint} failed with ${res.status}`);
  }
  return res.json();
}

async function waitForPageSettled(page) {
  await page.waitForLoadState('networkidle', { timeout: 15000 }).catch(() => {});
  await page.waitForTimeout(700);
}

/**
 * Sanitizes any live tokens, personal emails, or local loopback URLs in visible DOM text/inputs
 * before taking a screenshot so zero sensitive values ever appear in captured images.
 */
async function sanitizeDomForScreenshot(page) {
  await page.evaluate(() => {
    const sanitizeString = (str) => {
      if (!str) return str;
      return str
        .replace(/tbg_[A-Za-z0-9_-]{8,}/g, 'tbg_demo_placeholder_token_000000')
        .replace(/trmb_[A-Za-z0-9_-]{8,}/g, 'trmb_demo_placeholder_key')
        .replace(/[A-Za-z0-9._%+-]+@gmail\.com/gi, 'security@tromba.dev')
        .replace(/dev-admin@local/gi, 'appsec-admin@tromba.dev')
        .replace(/dev-appsecauditor@local/gi, 'appsec-auditor@tromba.dev')
        .replace(/dev-appsec@local/gi, 'appsec-auditor@tromba.dev')
        .replace(/dev-dev@local/gi, 'engineer@tromba.dev')
        .replace(/dev-licenseauditor@local/gi, 'license-auditor@tromba.dev')
        .replace(/dev-license@local/gi, 'license-auditor@tromba.dev')
        .replace(/http:\/\/127\.0\.0\.1:5173/g, 'https://portal.tromba.dev')
        .replace(/http:\/\/localhost:5173/g, 'https://portal.tromba.dev');
    };

    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    let node;
    while ((node = walker.nextNode())) {
      const next = sanitizeString(node.nodeValue);
      if (next !== node.nodeValue) node.nodeValue = next;
    }

    document.querySelectorAll('input, textarea').forEach((el) => {
      if (el.value) {
        const next = sanitizeString(el.value);
        if (next !== el.value) el.value = next;
      }
    });

    // Hide local Dev Auth role-switcher chrome if shown in header so screenshots look production-clean
    document.querySelectorAll('select, div, button').forEach((el) => {
      const txt = (el.textContent || '').trim();
      if (el.tagName === 'DIV' && /^Dev Role/i.test(txt) && txt.length < 60) {
        el.style.display = 'none';
      }
    });
  });
}

async function capture(page, filename, options = {}) {
  await sanitizeDomForScreenshot(page);
  await page.waitForTimeout(200);
  const target = path.join(OUT_DIR, filename);
  if (options.locator) {
    await options.locator.screenshot({ path: target });
  } else {
    await page.screenshot({ path: target, fullPage: Boolean(options.fullPage) });
  }
  console.log(`Captured ${filename}`);
}

async function main() {
  await fs.mkdir(OUT_DIR, { recursive: true });

  const authConfig = await fetch(`${BASE_URL}/api/v1/auth/config`).then((r) => r.json());
  const projectsResp = await apiGet('/api/v1/projects?pageSize=50');
  const projects = projectsResp.items || [];
  const bySlug = Object.fromEntries(projects.map((p) => [p.slug, p]));

  const acme = bySlug['acme-payments-api'];
  const contoso = bySlug['contoso-worker-svc'];
  if (!acme || !contoso) {
    throw new Error('Expected synthetic demo projects (acme-payments-api, contoso-worker-svc) in UAT portal.');
  }

  const acmeReviews = (await apiGet(`/api/v1/projects/${acme.id}/ai-reviews?page=1&pageSize=10`)).items || [];
  const completedReview = acmeReviews.find((r) => r.status === 'Completed') || acmeReviews[0];

  const craCases = (await apiGet('/api/v1/cra-cases?page=1&pageSize=10')).items || [];
  const activeCase = craCases.find((c) => c.advisoryId === 'CVE-2024-38095') || craCases[0];

  const browser = await chromium.launch({ headless: true });
  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    deviceScaleFactor: 2,
    extraHTTPHeaders: authConfig.devAuthEnabled ? { 'X-Dev-Role': 'Admin' } : {},
  });

  const page = await context.newPage();

  // If Local auth is enabled instead of Dev auth, sign in via runtime env vars
  if (!authConfig.devAuthEnabled && authConfig.localLoginEnabled) {
    const email = process.env.TROMBA_UAT_EMAIL;
    const password = process.env.TROMBA_UAT_PASSWORD;
    if (!email || !password) {
      throw new Error('Local auth mode active; supply TROMBA_UAT_EMAIL and TROMBA_UAT_PASSWORD via env vars.');
    }
    await page.goto(`${BASE_URL}/login`, { waitUntil: 'networkidle' });
    await page.fill('input[type="email"]', email);
    await page.fill('input[type="password"]', password);
    await page.click('button[type="submit"]');
    await waitForPageSettled(page);
  }

  // 01. Executive Dashboard Overview
  await page.goto(`${BASE_URL}/dashboard`, { waitUntil: 'networkidle' });
  await waitForPageSettled(page);
  await capture(page, '01-dashboard-overview.png');

  // 02. Multi-Project Portfolio Overview (fullPage so Trombudo, tromba, and all 4 synthetic demos appear together)
  await page.goto(`${BASE_URL}/projects`, { waitUntil: 'networkidle' });
  await waitForPageSettled(page);
  await capture(page, '02-portfolio-projects.png', { fullPage: true });

  // 03. Project Onboarding & SBOM Dependencies (contoso-worker-svc CycloneDX 1.6 imported Python/Go packages)
  await page.goto(`${BASE_URL}/projects/${contoso.id}?tab=dependencies`, { waitUntil: 'networkidle' });
  await waitForPageSettled(page);
  await capture(page, '03-project-onboarding-sbom.png');

  // 04. Admin Console -> AI Review Configuration & Usage
  await page.goto(`${BASE_URL}/admin/ai-review`, { waitUntil: 'networkidle' });
  await waitForPageSettled(page);
  await capture(page, '04-ai-review-config.png');

  // 05. Project AI Review Settings & Approved Guidance (acme-payments-api)
  await page.goto(`${BASE_URL}/projects/${acme.id}?tab=settings`, { waitUntil: 'networkidle' });
  await waitForPageSettled(page);
  const guidanceHeading = page.getByText('AI review guidance', { exact: false }).first();
  if (await guidanceHeading.count()) {
    await guidanceHeading.scrollIntoViewIfNeeded();
    await page.evaluate(() => window.scrollBy(0, -180));
    await page.waitForTimeout(300);
  }
  await capture(page, '05-ai-review-project-guidance.png');

  // 06. Project AI Review Detail (acme-payments-api PR #142 with live findings & code context coverage)
  if (completedReview) {
    await page.goto(`${BASE_URL}/projects/${acme.id}/ai-reviews/${completedReview.id}`, { waitUntil: 'networkidle' });
    await waitForPageSettled(page);
    await capture(page, '06-ai-review-detail.png');
  }

  // 07. Global AI Review Triage Queue & Precision Metrics
  await page.goto(`${BASE_URL}/ai-reviews`, { waitUntil: 'networkidle' });
  await waitForPageSettled(page);
  await capture(page, '07-ai-review-triage.png');

  // 08. Findings with Static Reachability, KEV & EPSS (acme-payments-api)
  await page.goto(`${BASE_URL}/projects/${acme.id}?tab=findings`, { waitUntil: 'networkidle' });
  await waitForPageSettled(page);
  await capture(page, '08-findings-reachability-kev.png');

  // 09. License Policy Gate & Audit Reasons
  await page.goto(`${BASE_URL}/licenses?view=policies`, { waitUntil: 'networkidle' });
  await waitForPageSettled(page);
  await capture(page, '09-license-policy-gate.png');

  // 10. License Inventory, Obligations & Curation Conflicts
  await page.goto(`${BASE_URL}/licenses?view=inventory`, { waitUntil: 'networkidle' });
  await waitForPageSettled(page);
  await capture(page, '10-license-inventory-curation.png');

  // 11. EU CRA & NIS2 Compliance Case & Legal Deadlines
  if (activeCase) {
    await page.goto(`${BASE_URL}/compliance?case=${activeCase.id}`, { waitUntil: 'networkidle' });
    await waitForPageSettled(page);
    await capture(page, '11-cra-nis2-compliance.png');
  }

  // 11b. EU CRA Exploited Vulnerabilities Signals
  await page.goto(`${BASE_URL}/compliance?tab=signals`, { waitUntil: 'networkidle' });
  await waitForPageSettled(page);
  await capture(page, '11b-cra-exploitation-signals.png');

  // 12. README Badges Integration (acme-payments-api Settings -> README Badges)
  await page.goto(`${BASE_URL}/projects/${acme.id}?tab=settings`, { waitUntil: 'networkidle' });
  await waitForPageSettled(page);
  const badgesHeading = page.getByText('README Badges', { exact: false }).first();
  if (await badgesHeading.count()) {
    await badgesHeading.scrollIntoViewIfNeeded();
    await page.waitForTimeout(400);
  }
  await capture(page, '12-badges-integration.png');

  // 13. Suppressions & Four-Eyes VEX Audit Trail
  await page.goto(`${BASE_URL}/suppressions`, { waitUntil: 'networkidle' });
  await waitForPageSettled(page);
  await capture(page, '13-suppressions-audit.png');

  await browser.close();
  console.log(`All screenshots saved to ${OUT_DIR}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
