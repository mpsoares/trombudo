---
title: Security, Operations & Compliance
description: Operational security notes for Tromba Portal — Data Protection keys, company backups, OpenTelemetry observability, GDPR minimization, and EU CRA / NIS2 readiness.
---

# Security, Operations & Compliance

Operating a software supply chain security platform requires the same rigor you demand from the applications it monitors. This guide covers Tromba's operational security controls and regulatory alignment.

## Data Protection Keys & Secret Encryption

Tromba encrypts stored third-party credentials (AI provider API keys, Azure DevOps PATs, and SMTP passwords) using **ASP.NET Core Data Protection**:

- **Persistent key ring required:** Mount a durable volume at `/var/lib/tromba/keys` (`DataProtection__KeyDirectory` in Docker Compose, or the `portal-data` PVC in the Helm chart).
- **Backup together with PostgreSQL:** Losing the Data Protection key ring renders encrypted secrets in a restored database unreadable. The `tromba-operator` backup workflow archives the PostgreSQL dump, encryption keys, and report artifacts together onto an encrypted backup volume (retaining the last 5 backups per company).
- **Zero plaintext secret leakage:** Passwords use ASP.NET Core `PasswordHasher`, pipeline API keys are stored as SHA-256 hashes, and structured logs apply built-in secret redaction.

## Observability & Health Probes

Tromba ships with native OpenTelemetry instrumentation (`OBS-01`):

- **Structured JSON logs** with automatic credential redaction and W3C `traceparent` correlation across HTTP requests, PostgreSQL queries, `job_runs`, and `outbox_messages`.
- **Bounded RED & domain metrics** exported over OTLP when `OTEL_EXPORTER_OTLP_ENDPOINT` is configured (or locally via the optional Aspire Dashboard compose profile).
- **Health endpoints:** `/healthz` (liveness) and `/readyz` (PostgreSQL readiness), plus **Admin Console → Integrations** live diagnostics.

## Backups, Upgrades & Disaster Recovery

- **Docker Compose UAT:** Preserve named volumes (`tromba_pgdata`, `tromba_keys`, `tromba_reports`). Never run `docker compose down -v` on environments with retained history.
- **Kubernetes Helm upgrades:** Run `helm upgrade` with `Recreate` strategy (single API pod) so EF Core migrations and `BackgroundJobs.sql` execute cleanly before serving traffic.
- **Company offboarding:** Before removing a company namespace/database, export every product's **EU CRA Evidence Report** (PDF/HTML/JSON) and immutable release CycloneDX 1.6 SBOMs, because deletion permanently removes cases and kept releases.

## GDPR, EU CRA & NIS2 Readiness

### Data Minimization (GDPR)

- **No customer production data required:** Tromba processes package manifests, SBOM metadata, vulnerability advisories, and (only when explicitly enabled) scrubbed production diff hunks.
- **Configurable AI snippet purging:** Use `MetadataOnly` mode to prevent storing any source code snippets in PostgreSQL, or enforce short `snippetRetentionDays` with automatic daily `AiReviewCleanup` and one-click emergency purge.
- **Minimal notifications:** Email alerts for CRA exploitation signals and deadlines contain only counts or case numbers — never vulnerability details, customer names, or source excerpts.

### EU Cyber Resilience Act (CRA) & NIS2 Alignment

Tromba provides concrete engineering workflows that support EU CRA (Article 14 reporting and Annex I SBOM/vulnerability handling) and NIS2 supply chain risk management:

- **Exploited vulnerability detection:** Automated CISA KEV monitoring across active baselines and immutable past releases, generating instant in-app notifications, email alerts, and optional work items.
- **10-year immutable Release SBOMs:** Freeze CycloneDX 1.6 SBOMs (with SHA-256 checksums) for every shipped product version and continuously monitor released packages even after projects are archived or reach end-of-support.
- **Article 14 deadline tracking:** Automatic calculation and reminder scheduling for **24-hour Early Warning**, **72-hour Notification**, and **14-day Final Report** deadlines, with pre-filled ENISA reporting drafts and an immutable case event history.
- **Audit-ready exports:** Generate complete Product Evidence Reports, License Decision Registers, VEX Risk-Acceptance Registers, and Third-Party Notices in PDF, HTML, JSON, CSV, SPDX 3.0.1, CycloneDX 1.6, and SARIF.

::: info Legal Disclaimer
Tromba tracks technical evidence, signals, and statutory countdown clocks to support your security and compliance teams. It does not make legal determinations, file submissions automatically with ENISA/CSIRTs, or constitute legal advice.
:::
