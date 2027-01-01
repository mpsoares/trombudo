<script setup lang="ts">
import { ref } from 'vue';
import { withBase } from 'vitepress';
import ScreenshotFigure from './ScreenshotFigure.vue';

interface ShowcaseItem {
  id: string;
  label: string;
  title: string;
  summary: string;
  src: string;
  alt: string;
  tutorialLink: string;
}

const showcaseItems: ShowcaseItem[] = [
  {
    id: 'dashboard',
    label: 'Executive Dashboard',
    title: 'Portfolio posture at a glance',
    summary:
      'Track open Critical/High vulnerabilities, KEV alerts, license compliance, and scan freshness across real repositories (Trombudo, tromba) and synthetic demo services.',
    src: '/screenshots/01-dashboard-overview.png',
    alt: 'Tromba Portal executive dashboard showing portfolio security posture across Trombudo, tromba, and synthetic demo projects',
    tutorialLink: '/tutorials/07-portfolio-overview',
  },
  {
    id: 'ai-review',
    label: 'AI Review & Triage',
    title: 'Opt-in AI PR security review with human-in-the-loop precision',
    summary:
      'Review production diffs with approved project guidance and bounded code context, then confirm, accept risk, or tune precision in the cross-project triage queue.',
    src: '/screenshots/07-ai-review-triage.png',
    alt: 'Tromba Portal cross-project AI Review triage queue showing model precision metrics and human-in-the-loop decisions',
    tutorialLink: '/tutorials/02-ai-review-setup',
  },
  {
    id: 'reachability',
    label: 'Reachability + KEV/EPSS',
    title: 'Cut alert noise with static reachability and exploit intelligence',
    summary:
      'Prioritize vulnerabilities that are actually reachable in production call paths and flagged in CISA KEV or high EPSS percentiles.',
    src: '/screenshots/08-findings-reachability-kev.png',
    alt: 'Tromba Portal project findings table showing static reachability verdicts, KEV badges, and EPSS scores',
    tutorialLink: '/tutorials/03-triaging-findings',
  },
  {
    id: 'licenses',
    label: 'License Curation',
    title: 'Policy-driven license gating and third-party notice evidence',
    summary:
      'Enforce Approved, Review Required, and Denied SPDX rules with recorded reasons, package approvals, obligation chips, and curation conflict detection.',
    src: '/screenshots/09-license-policy-gate.png',
    alt: 'Tromba Portal license policy table showing Approved, ReviewRequired, and Denied rules with audit reasons',
    tutorialLink: '/tutorials/04-license-policy-gate',
  },
  {
    id: 'cra',
    label: 'EU CRA & NIS2',
    title: 'Exploited vulnerability signals, immutable releases, and legal deadlines',
    summary:
      'Freeze CycloneDX 1.6 release SBOMs for 10 years, detect CISA KEV signals automatically, and track 24h / 72h / 14-day EU CRA Article 14 deadlines.',
    src: '/screenshots/11-cra-nis2-compliance.png',
    alt: 'Tromba Portal EU CRA compliance case showing 24-hour early warning, 72-hour notification, and 14-day final report deadlines',
    tutorialLink: '/tutorials/05-cra-nis2-compliance',
  },
  {
    id: 'portfolio',
    label: 'Multi-Project Portfolio',
    title: 'Unified view across .NET, TypeScript, Python, and Go services',
    summary:
      'Combine native Tromba CLI scans and CycloneDX/SPDX SBOM imports into one auditable inventory with component attribution and live README badges.',
    src: '/screenshots/02-portfolio-projects.png',
    alt: 'Tromba Portal projects list displaying Trombudo, tromba, and four synthetic demo services',
    tutorialLink: '/tutorials/07-portfolio-overview',
  },
];

const activeId = ref<string>(showcaseItems[0].id);

function activeItem(): ShowcaseItem {
  return showcaseItems.find((item) => item.id === activeId.value) ?? showcaseItems[0];
}

interface CliShowcaseItem {
  id: string;
  label: string;
  title: string;
  summary: string;
  src: string;
  alt: string;
  docLink: string;
  docLabel: string;
  sampleLink?: string;
  sampleLabel?: string;
}

const cliShowcaseItems: CliShowcaseItem[] = [
  {
    id: 'tui-results',
    label: 'Terminal UI',
    title: 'Keyboard-driven triage right in your terminal',
    summary:
      'Run `tromba` for compact setup profiles or `tromba scan` to jump straight into package-grouped results, blocking badges (`b`), dependency paths (`Space`), and scoped exports.',
    src: '/cli/screens/tui-results.png',
    alt: 'Tromba terminal UI results explorer grouped by package with BLOCK policy badges and fix versions',
    docLink: '/cli/tutorial#2-triage-in-the-terminal-ui',
    docLabel: 'Walk through the TUI →',
  },
  {
    id: 'tui-why',
    label: 'Dependency Paths',
    title: 'Trace every transitive path offline with tromba why',
    summary:
      'Inspect exactly which project and direct dependency pulled a vulnerable transitive package into your NuGet, npm, pnpm, or Yarn graph — completely offline.',
    src: '/cli/screens/tui-why.png',
    alt: 'Tromba dependency path tree showing how a transitive package enters the project',
    docLink: '/cli/reference#tromba-why',
    docLabel: 'See tromba why reference →',
  },
  {
    id: 'cli-table',
    label: 'CI Gate',
    title: 'Strict CI/CD exit codes with baselines and SARIF',
    summary:
      'Exit 1 on policy failure, exit 2 on incomplete assessments. Emit JSON, SARIF 2.1.0, PR comments, and CycloneDX SBOM + VEX from a single scan.',
    src: '/cli/screens/cli-table.png',
    alt: 'Tromba CLI table output with severity counts, policy rules, coverage, and findings',
    docLink: '/cli/tutorial#4-gate-ci',
    docLabel: 'Configure CI gating →',
  },
  {
    id: 'fix-dry-run',
    label: 'tromba fix',
    title: 'Transactional upgrades with --verify rollback',
    summary:
      'Preview Central Package Management and lockfile edits as a unified diff, then apply, rebuild, re-scan, and roll back automatically if anything breaks.',
    src: '/cli/screens/fix-dry-run.png',
    alt: 'tromba fix dry run showing planned manifest upgrades and unified diff',
    docLink: '/cli/fix',
    docLabel: 'Read tromba fix guide →',
  },
  {
    id: 'html-report',
    label: 'Interactive HTML',
    title: 'Self-contained offline remediation & license reports',
    summary:
      'Generate searchable, filterable HTML remediation plans, license audits, and suppression registers that open directly in any browser with zero server required.',
    src: '/cli/screens/html-report.png',
    alt: 'Interactive HTML remediation plan with search, filters, KPI cards, and risk-ordered queue',
    docLink: '/cli/output-formats',
    docLabel: 'Explore all 10 formats →',
    sampleLink: '/cli/samples/report.html',
    sampleLabel: 'Open live sample HTML →',
  },
  {
    id: 'org-dashboard',
    label: 'tromba org',
    title: 'Multi-repository dashboard without a server',
    summary:
      'Scan a directory of checkouts in parallel into a single static dashboard showing trends across runs, new vs. resolved findings, and shared vulnerable packages.',
    src: '/cli/screens/org-dashboard.png',
    alt: 'Tromba org dashboard with totals, trend chart, and per-repository status',
    docLink: '/cli/org',
    docLabel: 'Read tromba org guide →',
    sampleLink: '/cli/samples/org/index.html',
    sampleLabel: 'Open sample org dashboard →',
  },
];

const activeCliId = ref<string>(cliShowcaseItems[0].id);

function activeCliItem(): CliShowcaseItem {
  return cliShowcaseItems.find((item) => item.id === activeCliId.value) ?? cliShowcaseItems[0];
}

const pillars = [
  {
    tag: 'Vulnerability Triage',
    title: 'Static Reachability + KEV & EPSS',
    body: 'Separate exploitable production risk from unreachable transitive noise using symbol-level call chains, CISA KEV flags, EPSS percentiles, and VEX-backed four-eyes suppressions.',
    link: '/tutorials/03-triaging-findings',
  },
  {
    tag: 'AI Security Review',
    title: 'Opt-In AI PR Review with Guardrails',
    body: 'Run advisory PR security reviews with approved project guidance, secret redaction, bounded code context, token budgets, model benchmarks, and human-in-the-loop triage.',
    link: '/docs/ai-review',
  },
  {
    tag: 'License Governance',
    title: 'License Curation & CI/CD Gates',
    body: 'Enforce centralized SPDX policies and per-package approvals via `tromba scan --portal-strict`, track compliance obligations, and export full Decision Registers and Third-Party Notices.',
    link: '/tutorials/04-license-policy-gate',
  },
  {
    tag: 'Regulatory Readiness',
    title: 'EU CRA & NIS2 Compliance Engine',
    body: 'Group repositories into products, freeze immutable CycloneDX 1.6 release SBOMs with SHA-256 provenance, monitor KEV exploitation signals, and manage 24h / 72h / 14d reporting cases.',
    link: '/tutorials/05-cra-nis2-compliance',
  },
  {
    tag: 'SBOM & VEX Native',
    title: 'CLI Scans + Multi-Ecosystem SBOM Import',
    body: 'Scan .NET and npm directly with the Tromba CLI, or import CycloneDX 1.4–1.6 and SPDX 2.2–2.3 JSON SBOMs for Python, Go, Maven, and Cargo with automated OSV/NVD/GHSA matching.',
    link: '/tutorials/01-onboarding-sbom-vex',
  },
  {
    tag: 'Model A Isolation',
    title: 'Single-Tenant Self-Hosted Architecture',
    body: 'Deploy one isolated portal and PostgreSQL database per company via Docker Compose or Kubernetes Helm charts, backed by a dedicated Tenant Admin operator and OpenTelemetry diagnostics.',
    link: '/docs/architecture',
  },
];

const tutorials = [
  {
    num: '01',
    title: 'Onboarding a Repository & Generating SBOM/VEX',
    desc: 'Create a project, issue a scoped pipeline key, run CLI scans or import CycloneDX 1.6 SBOMs, and verify baseline provenance.',
    link: '/tutorials/01-onboarding-sbom-vex',
  },
  {
    num: '02',
    title: 'Configuring & Running AI Review on Findings',
    desc: 'Connect an OpenAI-compatible provider, set retention and code-context guardrails, approve project guidance, and inspect live PR reviews.',
    link: '/tutorials/02-ai-review-setup',
  },
  {
    num: '03',
    title: 'Triaging Critical & High Findings',
    desc: 'Combine static reachability, KEV/EPSS intelligence, AI Review findings, and four-eyes VEX suppressions.',
    link: '/tutorials/03-triaging-findings',
  },
  {
    num: '04',
    title: 'License Policy Curation & CI/CD Gating',
    desc: 'Author SPDX policies with audit reasons, resolve curation conflicts, and block non-compliant builds in CI.',
    link: '/tutorials/04-license-policy-gate',
  },
  {
    num: '05',
    title: 'EU CRA & NIS2 Compliance Evidence & Deadlines',
    desc: 'Register products, freeze release SBOMs, respond to CISA KEV signals, and track 24h / 72h / 14d reporting deadlines.',
    link: '/tutorials/05-cra-nis2-compliance',
  },
  {
    num: '06',
    title: 'Adding Live Status Badges to GitHub READMEs',
    desc: 'Enable per-project token-protected SVG badges for Security Health, Critical/High findings, and License status.',
    link: '/tutorials/06-readme-badges',
  },
  {
    num: '07',
    title: 'Multi-Project Portfolio Overview',
    desc: 'Navigate Tromba, Tromba Portal, and four synthetic demo services across teams, tiers, and ecosystems.',
    link: '/tutorials/07-portfolio-overview',
  },
];

const editions = [
  {
    name: 'Self-Hosted (MIT)',
    status: 'Available now',
    statusKind: 'available',
    description:
      'Run the core portal on your own infrastructure. Pair with the always-MIT Tromba CLI.',
    ctaLabel: 'Self-host quickstart →',
    ctaLink: '/docs/getting-started',
  },
  {
    name: 'Cloud (SaaS)',
    status: 'Coming soon / Waitlist',
    statusKind: 'planned',
    description:
      'Managed multi-tenant hosting, automated backups, extended retention, and included AI review quotas.',
    ctaLabel: 'See Cloud roadmap →',
    ctaLink: '/docs/editions-and-roadmap#phase-2-trombudo-cloud-next',
  },
  {
    name: 'Enterprise',
    status: 'Contact us',
    statusKind: 'enterprise',
    description:
      'Dedicated or air-gapped deployments, SSO/OIDC, custom governance workflows, and SLA support.',
    ctaLabel: 'Explore Enterprise scope →',
    ctaLink: '/docs/editions-and-roadmap#phase-3-enterprise-governance-later',
  },
];
</script>

<template>
  <div class="tromba-landing">
    <!-- Hero -->
    <section class="tromba-hero">
      <div class="tromba-container">
        <div class="tromba-hero-eyebrow">
          <img :src="withBase('/brand/tromba-icon.svg')" alt="" class="tromba-hero-icon" />
          <span>Open-Source CLI + Self-Hosted Supply Chain Security Portal</span>
        </div>

        <h1 class="tromba-hero-title">
          Control software supply chain risk — from
          <span class="tromba-accent">CI/CD gates</span> to
          <span class="tromba-accent">EU CRA compliance</span>.
        </h1>

        <p class="tromba-hero-subtitle">
          Tromba pairs a fast dependency and license scanner CLI with a centralized portal for
          SBOM/VEX inventories, static reachability, CISA KEV &amp; EPSS enrichment, curated license
          policies, opt-in <strong>AI PR Security Review</strong>, and auditable EU CRA / NIS2
          compliance workflows.
        </p>

        <div class="tromba-hero-actions">
          <a href="https://portal.tromba.dev" target="_blank" rel="noopener noreferrer" class="tromba-btn tromba-btn-primary">
            Explore Demo Portal
          </a>
          <a :href="withBase('/cli/')" class="tromba-btn tromba-btn-secondary">
            Tromba CLI Docs
          </a>
          <a :href="withBase('/docs/')" class="tromba-btn tromba-btn-secondary">
            Portal Docs
          </a>
          <a :href="withBase('/tutorials/')" class="tromba-btn tromba-btn-secondary">
            Scenario Tutorials
          </a>
          <a href="https://github.com/mpsoares/trombudo" target="_blank" rel="noopener noreferrer" class="tromba-btn tromba-btn-ghost">
            GitHub Repository →
          </a>
        </div>

        <div class="tromba-hero-stats">
          <div class="tromba-stat">
            <strong>Model A Isolation</strong>
            <span>Dedicated DB &amp; namespace per company</span>
          </div>
          <div class="tromba-stat">
            <strong>CycloneDX 1.6 &amp; SPDX 3.0.1</strong>
            <span>Immutable release SBOMs &amp; VEX taxonomy</span>
          </div>
          <div class="tromba-stat">
            <strong>Opt-In AI Review</strong>
            <span>Bounded context, secret redaction &amp; precision metrics</span>
          </div>
          <div class="tromba-stat">
            <strong>EU CRA &amp; NIS2 Ready</strong>
            <span>KEV signals + 24h / 72h / 14d deadline clocks</span>
          </div>
        </div>
      </div>
    </section>

    <!-- Live Screenshot Showcase -->
    <section class="tromba-section tromba-showcase-section">
      <div class="tromba-container">
        <div class="tromba-section-header">
          <p class="tromba-kicker">Real Portal Captures</p>
          <h2>See every workflow in action</h2>
          <p>
            Every screenshot below is captured directly from a running Tromba Portal instance
            showcasing our real open-source repositories (<strong>Trombudo</strong> and
            <strong>tromba</strong>) alongside clearly labeled synthetic demo services
            (<code>acme-payments-api</code>, <code>northwind-web-portal</code>,
            <code>contoso-worker-svc</code>, and <code>eu-grid-telemetry</code>).
          </p>
        </div>

        <div class="tromba-tabs" role="tablist" aria-label="Portal workflow screenshots">
          <button
            v-for="item in showcaseItems"
            :key="item.id"
            type="button"
            role="tab"
            :aria-selected="activeId === item.id"
            :class="['tromba-tab', { active: activeId === item.id }]"
            @click="activeId = item.id"
          >
            {{ item.label }}
          </button>
        </div>

        <div class="tromba-showcase-panel">
          <div class="tromba-showcase-meta">
            <div>
              <h3>{{ activeItem().title }}</h3>
              <p>{{ activeItem().summary }}</p>
            </div>
            <a :href="withBase(activeItem().tutorialLink)" class="tromba-inline-link">
              Follow step-by-step tutorial →
            </a>
          </div>
          <ScreenshotFigure
            :key="activeItem().id"
            :src="activeItem().src"
            :alt="activeItem().alt"
            :caption="`${activeItem().title} — Click to inspect full resolution.`"
          />
        </div>
      </div>
    </section>

    <!-- Standalone CLI Showcase -->
    <section class="tromba-section" id="cli">
      <div class="tromba-container">
        <div class="tromba-section-header">
          <p class="tromba-kicker">Tromba CLI · Always MIT</p>
          <h2>Start with one ~15 MB NativeAOT binary — no server required</h2>
          <p>
            Use <strong>Tromba CLI</strong> standalone on Windows or Linux for NuGet, npm, pnpm,
            and Yarn scanning, interactive terminal triage, offline OSV checks,
            <code>tromba fix</code> upgrades, and static HTML reports — then connect to Tromba
            Portal whenever you want centralized governance.
          </p>
        </div>

        <div class="tromba-cli-quickstart">
          <code>dotnet restore &amp;&amp; tromba scan .</code>
          <div class="tromba-cli-quicklinks">
            <a :href="withBase('/cli/tutorial')" class="tromba-inline-link">15-min CLI tutorial →</a>
            <a :href="withBase('/cli/reference')" class="tromba-inline-link">Command reference →</a>
            <a :href="withBase('/cli/samples')" class="tromba-inline-link">Sample reports →</a>
            <a href="https://github.com/mpsoares/trombudo/releases" target="_blank" rel="noopener noreferrer" class="tromba-inline-link">Download binaries →</a>
          </div>
        </div>

        <div class="tromba-tabs" role="tablist" aria-label="Tromba CLI captures">
          <button
            v-for="item in cliShowcaseItems"
            :key="item.id"
            type="button"
            role="tab"
            :aria-selected="activeCliId === item.id"
            :class="['tromba-tab', { active: activeCliId === item.id }]"
            @click="activeCliId = item.id"
          >
            {{ item.label }}
          </button>
        </div>

        <div class="tromba-showcase-panel">
          <div class="tromba-showcase-meta">
            <div>
              <h3>{{ activeCliItem().title }}</h3>
              <p>{{ activeCliItem().summary }}</p>
            </div>
            <div class="tromba-cli-meta-links">
              <a
                v-if="activeCliItem().sampleLink"
                :href="withBase(activeCliItem().sampleLink!)"
                target="_blank"
                rel="noopener noreferrer"
                class="tromba-inline-link"
              >
                {{ activeCliItem().sampleLabel }}
              </a>
              <a :href="withBase(activeCliItem().docLink)" class="tromba-inline-link">
                {{ activeCliItem().docLabel }}
              </a>
            </div>
          </div>
          <ScreenshotFigure
            :key="activeCliItem().id"
            :src="activeCliItem().src"
            :alt="activeCliItem().alt"
            :caption="`${activeCliItem().title} — Click to inspect full resolution.`"
          />
        </div>
      </div>
    </section>

    <!-- Capabilities -->
    <section class="tromba-section">
      <div class="tromba-container">
        <div class="tromba-section-header">
          <p class="tromba-kicker">Capabilities</p>
          <h2>Built for AppSec, License Auditors, and Platform Teams</h2>
          <p>
            A pragmatic modular monolith (.NET 10, PostgreSQL, React) with strict role separation
            between Developers, License Auditors, AppSec Auditors, and Admins.
          </p>
        </div>

        <div class="tromba-grid-3">
          <a
            v-for="pillar in pillars"
            :key="pillar.title"
            :href="withBase(pillar.link)"
            class="tromba-card"
          >
            <span class="tromba-card-tag">{{ pillar.tag }}</span>
            <h3>{{ pillar.title }}</h3>
            <p>{{ pillar.body }}</p>
            <span class="tromba-card-link">Learn more →</span>
          </a>
        </div>
      </div>
    </section>

    <!-- Architecture Strip -->
    <section class="tromba-section tromba-arch-section">
      <div class="tromba-container">
        <div class="tromba-arch-box">
          <div>
            <p class="tromba-kicker">Architecture</p>
            <h2>Simple to operate, isolated by design</h2>
            <p>
              Tromba avoids microservice sprawl. One CLI binary runs in CI/CD pipelines, syncing
              centralized policies over HTTP and uploading SBOMs, reachability verdicts, and
              optional PR diffs to a single-tenant portal backed by PostgreSQL and durable
              background jobs.
            </p>
            <div class="tromba-arch-actions">
              <a :href="withBase('/docs/architecture')" class="tromba-btn tromba-btn-primary">
                Read Architecture Guide
              </a>
              <a :href="withBase('/docs/getting-started')" class="tromba-btn tromba-btn-secondary">
                Run Locally with Docker
              </a>
            </div>
          </div>
          <pre class="tromba-arch-diagram"><code>┌──────────────────────────┐
│  Tromba CLI in CI / CD   │  GET  /api/v1/policy
│  (NuGet, npm, PR diffs)  │  POST /api/v1/scans
└────────────┬─────────────┘  POST /api/v1/projects/{slug}/pr-reviews
             ▼
┌──────────────────────────────────────────────────────────┐
│       Tromba Portal — Modular Monolith (.NET 10)         │
│  Ingestion · Governance · Scanning (OSV/KEV/AI) · Outbox │
└────────────┬────────────────────────────────┬────────────┘
             ▼                                ▼
  ┌─────────────────────┐          ┌─────────────────────┐
  │ PostgreSQL (Model A)│          │ React + Vite Portal │
  │ Per-company DB/Keys │          │ Local Auth / RBAC   │
  └─────────────────────┘          └─────────────────────┘</code></pre>
        </div>
      </div>
    </section>

    <!-- Tutorials -->
    <section class="tromba-section">
      <div class="tromba-container">
        <div class="tromba-section-header">
          <p class="tromba-kicker">Hands-On Playbooks</p>
          <h2>Seven End-to-End Scenario Tutorials</h2>
          <p>
            Walk through real portal configurations, CLI commands, API payloads, and high-resolution
            screenshots from first scan to EU CRA evidence export.
          </p>
        </div>

        <div class="tromba-tutorials-grid">
          <a
            v-for="t in tutorials"
            :key="t.num"
            :href="withBase(t.link)"
            class="tromba-tutorial-card"
          >
            <span class="tromba-tutorial-num">Tutorial {{ t.num }}</span>
            <h3>{{ t.title }}</h3>
            <p>{{ t.desc }}</p>
          </a>
        </div>
      </div>
    </section>

    <!-- Editions & Roadmap -->
    <section class="tromba-section tromba-editions-section" id="editions">
      <div class="tromba-container">
        <div class="tromba-section-header">
          <p class="tromba-kicker">Editions &amp; Roadmap</p>
          <h2>Start free on your own stack, scale when you need it</h2>
          <p>
            Run the MIT-licensed Tromba CLI and self-hosted portal today, with a transparent path
            toward managed Cloud hosting and Enterprise governance.
          </p>
        </div>

        <div class="tromba-grid-3">
          <a
            v-for="edition in editions"
            :key="edition.name"
            :href="withBase(edition.ctaLink)"
            class="tromba-card tromba-edition-card"
          >
            <div class="tromba-edition-head">
              <h3>{{ edition.name }}</h3>
              <span :class="['tromba-edition-badge', `is-${edition.statusKind}`]">
                {{ edition.status }}
              </span>
            </div>
            <p>{{ edition.description }}</p>
            <span class="tromba-card-link">{{ edition.ctaLabel }}</span>
          </a>
        </div>

        <div class="tromba-editions-footer">
          <p class="tromba-editions-note">
            Tromba CLI is always MIT. Existing MIT releases of Trombudo remain MIT; future cloud
            and enterprise features may require a commercial license.
          </p>
          <div class="tromba-cli-meta-links">
            <a href="mailto:info@tromba.dev" class="tromba-inline-link">
              Contact info@tromba.dev →
            </a>
            <a :href="withBase('/docs/editions-and-roadmap')" class="tromba-inline-link">
              Full editions comparison &amp; roadmap →
            </a>
          </div>
        </div>
      </div>
    </section>

    <!-- Bottom CTA -->
    <section class="tromba-section tromba-cta-section">
      <div class="tromba-container">
        <div class="tromba-cta-box">
          <h2>Ready to secure your software supply chain?</h2>
          <p>
            Explore the live demo portal, spin up a local Docker UAT stack in minutes, or get in
            touch at <a href="mailto:info@tromba.dev" class="tromba-inline-link">info@tromba.dev</a>.
          </p>
          <div class="tromba-hero-actions" style="justify-content: center;">
            <a href="https://portal.tromba.dev" target="_blank" rel="noopener noreferrer" class="tromba-btn tromba-btn-primary">
              Open Demo Portal
            </a>
            <a :href="withBase('/cli/tutorial')" class="tromba-btn tromba-btn-secondary">
              Start CLI Tutorial
            </a>
            <a :href="withBase('/docs/getting-started')" class="tromba-btn tromba-btn-secondary">
              Local UAT Quickstart
            </a>
            <a href="mailto:info@tromba.dev" class="tromba-btn tromba-btn-ghost">
              info@tromba.dev
            </a>
          </div>
        </div>
      </div>
    </section>
  </div>
</template>

<style scoped>
.tromba-landing {
  color: var(--vp-c-text-1);
}

.tromba-container {
  max-width: 1200px;
  margin: 0 auto;
  padding: 0 24px;
}

.tromba-hero {
  padding: 72px 0 56px;
  background: radial-gradient(circle at 18% 0%, rgba(20, 184, 166, 0.14), transparent 52%),
    radial-gradient(circle at 86% 10%, rgba(15, 23, 42, 0.08), transparent 45%);
  border-bottom: 1px solid var(--vp-c-divider);
}

.dark .tromba-hero {
  background: radial-gradient(circle at 18% 0%, rgba(45, 212, 191, 0.14), transparent 52%),
    radial-gradient(circle at 86% 10%, rgba(30, 41, 59, 0.45), transparent 50%);
}

.tromba-hero-eyebrow {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  padding: 6px 14px 6px 8px;
  border-radius: 999px;
  border: 1px solid var(--vp-c-divider);
  background: var(--vp-c-bg-soft);
  font-size: 0.85rem;
  font-weight: 600;
  color: var(--vp-c-text-2);
  margin-bottom: 24px;
}

.tromba-hero-icon {
  width: 22px;
  height: 22px;
  border-radius: 6px;
}

.tromba-hero-title {
  font-size: clamp(2.2rem, 4.4vw, 3.6rem);
  font-weight: 800;
  line-height: 1.12;
  letter-spacing: -0.03em;
  max-width: 900px;
  margin: 0 0 20px;
}

.tromba-accent {
  color: var(--vp-c-brand-1);
}

.tromba-hero-subtitle {
  font-size: 1.125rem;
  line-height: 1.65;
  color: var(--vp-c-text-2);
  max-width: 760px;
  margin: 0 0 32px;
}

.tromba-hero-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  align-items: center;
}

.tromba-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 11px 20px;
  border-radius: 10px;
  font-weight: 600;
  font-size: 0.95rem;
  text-decoration: none;
  transition: all 0.18s ease;
}

.tromba-btn-primary {
  background: var(--vp-c-brand-1);
  color: #ffffff;
  border: 1px solid transparent;
}

.dark .tromba-btn-primary {
  color: #020617;
}

.tromba-btn-primary:hover {
  background: var(--vp-c-brand-2);
  transform: translateY(-1px);
}

.tromba-btn-secondary {
  background: var(--vp-c-bg-soft);
  color: var(--vp-c-text-1);
  border: 1px solid var(--vp-c-divider);
}

.tromba-btn-secondary:hover {
  border-color: var(--vp-c-brand-1);
  color: var(--vp-c-brand-1);
}

.tromba-btn-ghost {
  color: var(--vp-c-text-2);
  padding: 11px 12px;
}

.tromba-btn-ghost:hover {
  color: var(--vp-c-brand-1);
}

.tromba-hero-stats {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 16px;
  margin-top: 44px;
  padding-top: 28px;
  border-top: 1px solid var(--vp-c-divider);
}

.tromba-stat {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.tromba-stat strong {
  font-size: 0.95rem;
  font-weight: 700;
  color: var(--vp-c-text-1);
}

.tromba-stat span {
  font-size: 0.85rem;
  color: var(--vp-c-text-2);
}

.tromba-section {
  padding: 68px 0;
}

.tromba-showcase-section {
  background: var(--vp-c-bg-alt);
  border-bottom: 1px solid var(--vp-c-divider);
}

.tromba-section-header {
  max-width: 780px;
  margin-bottom: 28px;
}

.tromba-kicker {
  font-size: 0.8rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  color: var(--vp-c-brand-1);
  margin: 0 0 8px;
}

.tromba-section-header h2 {
  font-size: clamp(1.65rem, 2.8vw, 2.25rem);
  font-weight: 800;
  letter-spacing: -0.02em;
  margin: 0 0 12px;
  line-height: 1.2;
}

.tromba-section-header p {
  font-size: 1rem;
  line-height: 1.65;
  color: var(--vp-c-text-2);
  margin: 0;
}

.tromba-tabs {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 20px;
}

.tromba-tab {
  padding: 8px 14px;
  border-radius: 999px;
  border: 1px solid var(--vp-c-divider);
  background: var(--vp-c-bg);
  color: var(--vp-c-text-2);
  font-size: 0.875rem;
  font-weight: 600;
  cursor: pointer;
  transition: all 0.15s ease;
}

.tromba-tab:hover {
  border-color: var(--vp-c-brand-1);
  color: var(--vp-c-text-1);
}

.tromba-tab.active {
  background: var(--vp-c-brand-1);
  color: #ffffff;
  border-color: var(--vp-c-brand-1);
}

.dark .tromba-tab.active {
  color: #020617;
}

.tromba-showcase-panel {
  background: var(--vp-c-bg);
  border: 1px solid var(--vp-c-divider);
  border-radius: 16px;
  padding: 20px 24px 8px;
}

.tromba-showcase-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-end;
  justify-content: space-between;
  gap: 16px;
}

.tromba-showcase-meta h3 {
  font-size: 1.2rem;
  font-weight: 700;
  margin: 0 0 6px;
}

.tromba-showcase-meta p {
  margin: 0;
  font-size: 0.95rem;
  color: var(--vp-c-text-2);
  max-width: 740px;
  line-height: 1.55;
}

.tromba-inline-link {
  font-size: 0.9rem;
  font-weight: 600;
  color: var(--vp-c-brand-1);
  text-decoration: none;
  white-space: nowrap;
}

.tromba-inline-link:hover {
  text-decoration: underline;
}

.tromba-cli-quickstart {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 14px 20px;
  padding: 14px 18px;
  border-radius: 12px;
  border: 1px solid var(--vp-c-divider);
  background: var(--vp-c-bg-soft);
  margin-bottom: 20px;
}

.tromba-cli-quickstart code {
  font-size: 0.92rem;
  font-weight: 600;
  color: var(--vp-c-text-1);
}

.tromba-cli-quicklinks,
.tromba-cli-meta-links {
  display: flex;
  flex-wrap: wrap;
  gap: 14px;
  align-items: center;
}

.tromba-grid-3 {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
  gap: 20px;
}

.tromba-card {
  display: flex;
  flex-direction: column;
  padding: 24px;
  border-radius: 14px;
  border: 1px solid var(--vp-c-divider);
  background: var(--vp-c-bg-soft);
  text-decoration: none;
  color: inherit;
  transition: border-color 0.18s ease, transform 0.18s ease;
}

.tromba-card:hover {
  border-color: var(--vp-c-brand-1);
  transform: translateY(-2px);
}

.tromba-card-tag {
  font-size: 0.75rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--vp-c-brand-1);
  margin-bottom: 10px;
}

.tromba-card h3 {
  font-size: 1.1rem;
  font-weight: 700;
  margin: 0 0 10px;
}

.tromba-card p {
  font-size: 0.92rem;
  line-height: 1.6;
  color: var(--vp-c-text-2);
  margin: 0 0 16px;
  flex: 1;
}

.tromba-card-link {
  font-size: 0.875rem;
  font-weight: 600;
  color: var(--vp-c-brand-1);
}

.tromba-arch-section {
  background: var(--vp-c-bg-alt);
  border-top: 1px solid var(--vp-c-divider);
  border-bottom: 1px solid var(--vp-c-divider);
}

.tromba-arch-box {
  display: grid;
  grid-template-columns: minmax(280px, 1fr) minmax(320px, 1.15fr);
  gap: 32px;
  align-items: center;
}

@media (max-width: 900px) {
  .tromba-arch-box {
    grid-template-columns: 1fr;
  }
}

.tromba-arch-box h2 {
  font-size: 1.8rem;
  font-weight: 800;
  margin: 0 0 12px;
  line-height: 1.2;
}

.tromba-arch-box p {
  color: var(--vp-c-text-2);
  line-height: 1.65;
  margin: 0 0 24px;
}

.tromba-arch-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
}

.tromba-arch-diagram {
  margin: 0;
  padding: 20px;
  border-radius: 14px;
  background: #0f172a;
  color: #e2e8f0;
  font-size: 0.8rem;
  line-height: 1.5;
  overflow-x: auto;
  border: 1px solid rgba(45, 212, 191, 0.28);
}

.tromba-tutorials-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
  gap: 16px;
}

.tromba-tutorial-card {
  display: block;
  padding: 20px;
  border-radius: 12px;
  border: 1px solid var(--vp-c-divider);
  background: var(--vp-c-bg-soft);
  text-decoration: none;
  color: inherit;
  transition: border-color 0.18s ease, transform 0.18s ease;
}

.tromba-tutorial-card:hover {
  border-color: var(--vp-c-brand-1);
  transform: translateY(-2px);
}

.tromba-tutorial-num {
  display: inline-block;
  font-size: 0.75rem;
  font-weight: 700;
  padding: 2px 8px;
  border-radius: 999px;
  background: var(--vp-c-brand-soft);
  color: var(--vp-c-brand-1);
  margin-bottom: 10px;
}

.tromba-tutorial-card h3 {
  font-size: 1rem;
  font-weight: 700;
  margin: 0 0 8px;
  line-height: 1.35;
}

.tromba-tutorial-card p {
  font-size: 0.88rem;
  line-height: 1.55;
  color: var(--vp-c-text-2);
  margin: 0;
}

.tromba-editions-section {
  background: var(--vp-c-bg-alt);
  border-top: 1px solid var(--vp-c-divider);
  border-bottom: 1px solid var(--vp-c-divider);
}

.tromba-edition-card {
  background: var(--vp-c-bg);
}

.tromba-edition-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 12px;
}

.tromba-edition-head h3 {
  margin: 0;
}

.tromba-edition-badge {
  display: inline-flex;
  align-items: center;
  padding: 3px 10px;
  border-radius: 999px;
  font-size: 0.75rem;
  font-weight: 700;
  white-space: nowrap;
}

.tromba-edition-badge.is-available {
  background: rgba(16, 185, 129, 0.14);
  color: #047857;
}

.dark .tromba-edition-badge.is-available {
  background: rgba(16, 185, 129, 0.2);
  color: #34d399;
}

.tromba-edition-badge.is-planned {
  background: var(--vp-c-brand-soft);
  color: var(--vp-c-brand-1);
}

.tromba-edition-badge.is-enterprise {
  background: rgba(100, 116, 139, 0.14);
  color: var(--vp-c-text-2);
}

.tromba-editions-footer {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px 24px;
  margin-top: 20px;
  padding-top: 16px;
  border-top: 1px solid var(--vp-c-divider);
}

.tromba-editions-note {
  margin: 0;
  font-size: 0.85rem;
  line-height: 1.55;
  color: var(--vp-c-text-2);
  max-width: 780px;
}

.tromba-cta-section {
  padding-top: 24px;
  padding-bottom: 84px;
}

.tromba-cta-box {
  text-align: center;
  padding: 48px 28px;
  border-radius: 18px;
  border: 1px solid var(--vp-c-divider);
  background: linear-gradient(135deg, rgba(20, 184, 166, 0.12), rgba(15, 23, 42, 0.04));
}

.dark .tromba-cta-box {
  background: linear-gradient(135deg, rgba(45, 212, 191, 0.12), rgba(15, 23, 42, 0.65));
}

.tromba-cta-box h2 {
  font-size: clamp(1.5rem, 2.5vw, 2rem);
  font-weight: 800;
  margin: 0 0 12px;
}

.tromba-cta-box p {
  max-width: 580px;
  margin: 0 auto 28px;
  color: var(--vp-c-text-2);
  line-height: 1.6;
}
</style>
