---
title: Architecture & Model A Isolation
description: High-level design of Tromba Portal — Model A single-tenant isolation, CLI/Portal HTTP contracts, modular monolith boundaries, and durable background jobs.
---

# Architecture & Model A Isolation

Tromba is engineered for **high operational reliability and strict tenant isolation without microservice overhead**. Instead of multi-tenant row-level filtering inside a shared database, Tromba deploys **Model A isolation**: one dedicated portal installation, namespace, database, and encryption key ring per company.

## High-Level System Topology

```text
┌──────────────────────────────────────────────────────────────────────┐
│                   Tromba CLI / TUI (CI/CD & Local)                   │
│  GET  /api/v1/policy?project=<slug>       (Sync licenses & VEX)      │
│  POST /api/v1/policy/packages             (Per-package permission)   │
│  POST /api/v1/scans                       (SBOM + findings upload)   │
│  POST /api/v1/projects/{slug}/reachability(Async call-graph verdicts)│
│  POST /api/v1/projects/{slug}/pr-reviews  (Opt-in scrubbed PR diff)  │
└─────────────────────────────────┬────────────────────────────────────┘
                                  │ HTTPS + X-Api-Key (SHA-256 hashed)
                                  ▼
┌──────────────────────────────────────────────────────────────────────┐
│              Tromba Portal API — Modular Monolith (.NET 10)          │
│                                                                      │
│  ┌─────────────┐  ┌──────────────┐  ┌─────────────┐  ┌────────────┐  │
│  │  Ingestion  │  │  Governance  │  │  Scanning   │  │Integrations│  │
│  │ SBOM, Scans │  │ Policies,VEX │  │ OSV/KEV/NVD │  │ Outbox,ADO │  │
│  │ Releases    │  │ CRA,SLA,RBAC │  │ AI Review   │  │ SMTP,Jobs  │  │
│  └─────────────┘  └──────────────┘  └─────────────┘  └────────────┘  │
└───────────────────┬──────────────────────────────────┬───────────────┘
                    │ EF Core + Advisory Locks         │ OpenAPI-typed REST
                    ▼                                  ▼
         ┌──────────────────────┐           ┌──────────────────────┐
         │  PostgreSQL 17       │           │ React + Vite + UI    │
         │  (1 DB per company)  │           │ Cookie Session / RBAC│
         └──────────────────────┘           └──────────────────────┘
```

## Four Backend Modules

The ASP.NET Core backend is structured as a clean **Modular Monolith** with explicit boundaries:

1. **Ingestion (`Modules/Ingestion`):** Handles CLI scan ingestion (`POST /api/v1/scans`), CycloneDX 1.4–1.6 and SPDX 2.2–2.3 JSON SBOM imports (`POST /api/v1/sbom-imports`), monorepo component attribution, protected-branch baseline selection, immutable CRA Releases, and CycloneDX 1.6 / SPDX 3.0.1 / PDF / HTML / SARIF reporting.
2. **Governance (`Modules/Governance`):** Owns centralized license policies (with mandatory audit reasons), license identification rules, package approvals, VEX-typed suppressions with four-eyes approval, SLA policies and MTTR clocks, EU CRA Products and Cases, and the append-only `AuditLogs` ledger.
3. **Scanning (`Modules/Scanning`):** Runs continuous vulnerability enrichment against OSV, GitHub Advisories (GHSA), NVD, CISA KEV, and EPSS; evaluates license policies for SBOM-imported projects; synchronizes package health signals (deprecated, unlisted, abandoned, typosquat) and product watchlists (NVD, ENISA EUVD, KEV); and executes opt-in **AI PR Security Reviews** and **Model Benchmarks** via bounded in-memory workers.
4. **Integrations (`Modules/Integrations`):** Runs durable background jobs with PostgreSQL advisory locks (`JobRunner` / `job_runs`), reliable transactional Outbox delivery (`outbox_messages`) with retries and dead-letter recovery, Azure DevOps work item and PR comment posters, and SMTP email notifications.

## Durable Background Jobs

Tromba runs scheduled and on-demand background jobs coordinated via PostgreSQL advisory locks and tracked in `job_runs` (visible to Admins under **Admin Console → Operations**):

| Job | Default Cadence | Responsibility |
| :--- | :--- | :--- |
| `FeedSync` | Every 6 hours | Synchronizes CISA KEV, EPSS, and advisory metadata caches. |
| `ActiveScan` | Every 6 hours + on SBOM import | Matches stored project and immutable release SBOMs against OSV, GHSA, NVD, and KEV; raises CRA exploitation signals. |
| `LicenseEvaluation` | Every 6 hours + on policy/SBOM change | Evaluates effective SPDX policies for SBOM-imported projects and reconciles `License` findings. |
| `PackageHealthSync` | Scheduled | Checks NuGet and npm registries for deprecated, unlisted, or abandoned packages and fills missing registry licenses. |
| `WatchlistSync` | Every 6 hours | Monitors non-package product advisories across NVD API 2.0, ENISA EUVD, CISA KEV, and ENISA KEV. |
| `SlaAlerts` | Every 5 minutes | Evaluates SLA breach and warning checkpoints against active production findings. |
| `CraDeadlines` | Every 15 minutes | Dispatches in-app and email reminders for 24h, 72h, and 14-day EU CRA reporting deadlines. |
| `OutboxDispatcher` | Every 30 seconds | Delivers Azure DevOps work items, Azure DevOps PR review comments, and notification emails with dead-letter recovery. |
| `ReportGenerator` / `ReportCleanup` | Continuous / Daily | Generates asynchronous PDF, HTML, JSON, CSV, and Third-Party Notice bundles and prunes expired artifacts. |
| `AiReviewCleanup` | Daily | Purges expired AI review code snippets, explanations, and suggested fixes per retention policy. |

## Model A Single-Tenant Isolation (Kubernetes)

When hosting multiple companies, Tromba enforces **Model A isolation** via the `deploy/helm/tromba-portal` Helm chart and the standalone `operator/` (**Tenant Admin Tool**):

- **Namespace boundary:** Each company runs in `company-<name>` with `pod-security.kubernetes.io/enforce=restricted` and NetworkPolicies allowing only the web pod to reach the API pod.
- **Database boundary:** Each company owns a dedicated non-superuser PostgreSQL role (`company_<name>`) and database (`REVOKE ALL ON DATABASE ... FROM PUBLIC`).
- **Key boundary:** Each company mounts its own persistent volume (`portal-data`) holding its ASP.NET Core Data Protection key ring (encrypting Azure DevOps PATs, AI provider keys, and SMTP credentials).
- **Single-replica backend:** Because encryption keys, report files, and AI review queues are process-local, keep `backend` at a single replica with a `Recreate` rollout strategy.
- **Zero shared runtime code:** The optional `tromba-operator` tool (`deploy/helm/tromba-operator`) manages company provisioning, backups, upgrades, suspension, and removal via `kubectl port-forward` with no public ingress in production.

## CLI / Portal Contract Discipline

The Tromba CLI (`cli/`) and Portal (`backend/`, `frontend/`) share **zero compiled code** and communicate exclusively over versioned, tolerant HTTP JSON contracts:

- **Offline resilience:** The CLI runs standalone or with cached policies when the portal is unreachable, unless `--portal-strict` is explicitly enabled in CI.
- **Explicit project creation:** Scan uploads never create unknown projects silently; pipelines receive `404 project_not_found` unless a global key explicitly opts in with `--portal-create-project`.
- **Advisory AI separation:** AI PR review results live in dedicated `ai_reviews` / `ai_review_findings` tables and never alter SBOM inventories, SCA findings, SLA clocks, CRA signals, or CI exit codes.
