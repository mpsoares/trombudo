# Portal documentation

These pages describe how shipped behavior works, for people who use or run the portal. They are not plans: intent and acceptance criteria live in `plan/specs/`, and code on `main` wins if a page is out of date (`AGENTS.md`, "Source of Truth").

Write or update the page for a feature in the same pull request that changes it (`plan/WORKFLOW.md`, "Docs Discipline"). One page per feature; add it to the table below.

The CLI has its own documentation in `cli/docs/` (imported from upstream; see `plan/specs/cli-embedding.md`).

## Pages

| Page | Covers |
| :--- | :--- |
| [operator.md](operator.md) | Read-only Operator for Docker development and UAT |
| [local-auth.md](local-auth.md) | Local accounts, sign-in modes, user administration, audit actions |
| [admin-console.md](admin-console.md) | Unified `/admin` console: company details, access, API keys, projects, feeds, jobs, outbox, integrations |
| [projects.md](projects.md) | Projects, product groups, ownership, scan diffs and archiving |
| [monorepo-components.md](monorepo-components.md) | Monorepo components, classification overrides, partial scans, and non-production SLA exclusion |
| [project-creation.md](project-creation.md) | Explicit project creation, missing slugs and migration for older clients |
| [scan-upload.md](scan-upload.md) | Pipeline API keys, policy sync and scan upload |
| [ai-pr-review.md](ai-pr-review.md) | Opt-in PR review API and CLI, Azure Pipelines, PR comments, provider setup, privacy, quotas and cleanup |
| [ai-fix.md](ai-fix.md) | Developer-local Portal AI Fix gateway, PAT authentication, separate global/developer budgets and privacy |
| [sbom-import.md](sbom-import.md) | CycloneDX/SPDX JSON SBOM import, purl mapping, inventory-only reconciliation and pipeline curl usage |
| [vex.md](vex.md) | VEX documents (CycloneDX VEX, OpenVEX), how findings are mapped, SBOM and VEX export for pipelines |
| [protected-branches.md](protected-branches.md) | Protected branches, baseline selection and tolerant ingestion warnings |
| [dashboard.md](dashboard.md) | Executive dashboard, triage inbox and executive digest |
| [suppression-review.md](suppression-review.md) | Suppression requests, review and audit log |
| [background-jobs.md](background-jobs.md) | Job schedules, Azure DevOps settings, outbox delivery and retries |
| [github.md](github.md) | Selecting the ticket provider, GitHub Issues and pull request comments, public repositories |
| [reporting.md](reporting.md) | `/reports` workspace, `ReportModel`, PDF/HTML/CSV/JSON/NOTICE artifacts, retention, `ReportGenerator` & `ReportCleanup` |
| [monitoring.md](monitoring.md) | OpenTelemetry logging/tracing/metrics, secret redaction, `/healthz` + `/readyz`, Admin diagnostics |
| [sla-engine.md](sla-engine.md) | SLA policies, clocks, checkpoints, `SlaAlerts` job |
| [advisory-feeds.md](advisory-feeds.md) | Finding details drawer, advisory lookups |
| [package-health.md](package-health.md) | Portal-owned NuGet/npm package health signals, sync job, and settings |
| [notifications.md](notifications.md) | The notification list and the alerts for new vulnerabilities in stored SBOMs |
| [package-scoring.md](package-scoring.md) | Security, activity, popularity and quality scores of packages and projects, their public sources, and settings |
| [reachability.md](reachability.md) | Reachability verdicts from the CLI |
| [assessment-metadata.md](assessment-metadata.md) | Assessment completeness and dependency scope |
| [license-compliance.md](license-compliance.md) | License obligations, curation and notice evidence |
| [license-policy-preview.md](license-policy-preview.md) | Previewing a license policy change |
| [suppression-taxonomy.md](suppression-taxonomy.md) | Suppression reasons and rule status |
| [project-badges.md](project-badges.md) | README badges |
| [upgrade-campaigns.md](upgrade-campaigns.md) | Dependency sprawl and upgrade campaigns |
| [war-room.md](war-room.md) | Zero-day incident impact, response and ticket status |
| [watchlist.md](watchlist.md) | Product watchlist rules, `WatchlistSync` (NVD, ENISA EUVD, KEV), `/watchlist` triage and work items |
| [about.md](about.md) | Discreet `/about` page, software versions, enabled modules, MIT license, and Tromba-generated third-party notices |
| [editions-and-roadmap.md](editions-and-roadmap.md) | Licensing model, Self-Hosted (MIT) vs. Cloud & Enterprise comparison, roadmap, and modularity boundary |
