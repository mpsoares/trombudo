import { defineConfig } from 'vitepress';

const rawBase = process.env.SITE_BASE || '/';
const normalizedBase = rawBase.startsWith('/')
  ? rawBase.endsWith('/')
    ? rawBase
    : `${rawBase}/`
  : `/${rawBase}/`;

const siteUrl = (process.env.SITE_URL || 'https://tromba.dev').replace(/\/+$/, '');

export default defineConfig({
  title: 'Tromba',
  description:
    'Software supply chain security, static reachability, KEV/EPSS enrichment, license curation, AI PR security review, and EU CRA / NIS2 compliance readiness.',
  lang: 'en-US',
  base: normalizedBase,
  cleanUrls: true,
  lastUpdated: true,
  ignoreDeadLinks: false,
  srcExclude: ['public/**'],

  sitemap: {
    hostname: siteUrl,
  },

  head: [
    ['link', { rel: 'icon', href: `${normalizedBase}brand/favicon.ico`, sizes: 'any' }],
    ['link', { rel: 'icon', type: 'image/svg+xml', href: `${normalizedBase}brand/tromba-icon.svg` }],
    ['link', { rel: 'apple-touch-icon', sizes: '256x256', href: `${normalizedBase}brand/tromba-icon-256.png` }],
    ['meta', { name: 'theme-color', content: '#0f172a' }],
    ['meta', { property: 'og:type', content: 'website' }],
    ['meta', { property: 'og:site_name', content: 'Tromba' }],
    [
      'meta',
      {
        property: 'og:title',
        content: 'Tromba — Software Supply Chain Security, AI Review & EU CRA Readiness',
      },
    ],
    [
      'meta',
      {
        property: 'og:description',
        content:
          'Unified CLI and self-hosted portal for SBOM/VEX management, static reachability, KEV/EPSS triage, license policy gating, opt-in AI PR review, and EU CRA / NIS2 compliance.',
      },
    ],
    ['meta', { property: 'og:image', content: `${siteUrl}${normalizedBase}screenshots/01-dashboard-overview.png` }],
    ['meta', { name: 'twitter:card', content: 'summary_large_image' }],
  ],

  themeConfig: {
    logo: {
      light: '/brand/tromba-logo.svg',
      dark: '/brand/tromba-logo-dark.svg',
      alt: 'Tromba',
    },
    siteTitle: false,

    nav: [
      { text: 'CLI', link: '/cli/', activeMatch: '^/cli/' },
      { text: 'Portal Docs', link: '/docs/', activeMatch: '^/docs/(?!editions-and-roadmap)' },
      { text: 'Tutorials', link: '/tutorials/', activeMatch: '^/tutorials/' },
      { text: 'Roadmap', link: '/docs/editions-and-roadmap' },
      { text: 'Demo Portal', link: 'https://portal.tromba.dev' },
      {
        text: 'GitHub',
        items: [
          { text: 'Tromba Portal & CLI (Monorepo)', link: 'https://github.com/mpsoares/trombudo' },
          { text: 'CLI Releases (cli-v*)', link: 'https://github.com/mpsoares/trombudo/releases' },
          { text: 'Upstream CLI Repo', link: 'https://github.com/mpsoares/tromba' },
        ],
      },
    ],

    sidebar: {
      '/cli/': [
        {
          text: 'Start Here',
          items: [
            { text: 'CLI Overview & Install', link: '/cli/' },
            { text: 'Tutorial: First Scan to CI Gate', link: '/cli/tutorial' },
          ],
        },
        {
          text: 'CLI Guides',
          items: [
            { text: 'Configuration', link: '/cli/configuration' },
            { text: 'Output Formats', link: '/cli/output-formats' },
            { text: 'tromba licenses', link: '/cli/licenses' },
            { text: 'tromba fix', link: '/cli/fix' },
            { text: 'tromba org', link: '/cli/org' },
            { text: 'Reachability Analysis', link: '/cli/reachability' },
            { text: 'Package Health Signals', link: '/cli/package-health' },
            { text: 'Tromba vs Trivy', link: '/cli/trivy' },
            { text: 'Azure DevOps Integration', link: '/cli/azure-devops' },
          ],
        },
        {
          text: 'Reference & Samples',
          items: [
            { text: 'Command Line (--help)', link: '/cli/reference' },
            { text: 'Sample Reports & Screenshots', link: '/cli/samples' },
            { text: 'Sample PR Comment', link: '/cli/pr-comment' },
            { text: 'Sample Action Plan', link: '/cli/action-plan' },
          ],
        },
        {
          text: 'Tromba Portal',
          items: [
            { text: 'Portal Documentation', link: '/docs/' },
            { text: 'Portal Scenario Tutorials', link: '/tutorials/' },
          ],
        },
      ],
      '/docs/': [
        {
          text: 'Platform Documentation',
          items: [
            { text: 'Overview', link: '/docs/' },
            { text: 'Architecture & Model A Isolation', link: '/docs/architecture' },
            { text: 'Getting Started & Local UAT', link: '/docs/getting-started' },
            { text: 'Authentication & RBAC', link: '/docs/authentication' },
            { text: 'AI Review & Guardrails', link: '/docs/ai-review' },
            { text: 'Live README Status Badges', link: '/docs/badges' },
            { text: 'Security, Operations & Compliance', link: '/docs/security-operations' },
            { text: 'Editions & Roadmap', link: '/docs/editions-and-roadmap' },
          ],
        },
        {
          text: 'Tromba CLI',
          items: [
            { text: 'CLI Overview & Guides', link: '/cli/' },
            { text: 'CLI Quickstart Tutorial', link: '/cli/tutorial' },
            { text: 'Command Line Reference', link: '/cli/reference' },
            { text: 'Sample CLI Reports', link: '/cli/samples' },
          ],
        },
        {
          text: 'Hands-On Scenarios',
          items: [
            { text: 'All 7 Scenario Tutorials', link: '/tutorials/' },
          ],
        },
      ],
      '/tutorials/': [
        {
          text: 'Scenario Tutorials',
          items: [
            { text: 'Tutorials Overview', link: '/tutorials/' },
            { text: '1. Onboarding & SBOM/VEX', link: '/tutorials/01-onboarding-sbom-vex' },
            { text: '2. Configuring & Running AI Review', link: '/tutorials/02-ai-review-setup' },
            { text: '3. Triaging Critical & High Findings', link: '/tutorials/03-triaging-findings' },
            { text: '4. License Policy & CI/CD Gating', link: '/tutorials/04-license-policy-gate' },
            { text: '5. EU CRA & NIS2 Compliance', link: '/tutorials/05-cra-nis2-compliance' },
            { text: '6. Live Status Badges in READMEs', link: '/tutorials/06-readme-badges' },
            { text: '7. Multi-Project Portfolio Overview', link: '/tutorials/07-portfolio-overview' },
          ],
        },
        {
          text: 'Reference',
          items: [
            { text: 'Portal Documentation', link: '/docs/' },
            { text: 'Tromba CLI Documentation', link: '/cli/' },
          ],
        },
      ],
    },

    search: {
      provider: 'local',
    },

    socialLinks: [
      { icon: 'github', link: 'https://github.com/mpsoares/trombudo' },
    ],

    footer: {
      message: 'Tromba CLI is always MIT. Core Trombudo portal is MIT for self-hosting; see Editions & Roadmap for planned Cloud & Enterprise options.',
      copyright: '© Tromba — Open-source CLI & Self-Hosted Portal · Contact: <a href="mailto:info@tromba.dev">info@tromba.dev</a>',
    },

    outline: {
      level: [2, 3],
    },
  },
});
