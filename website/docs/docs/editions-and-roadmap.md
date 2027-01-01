---
title: Editions & Roadmap
description: Compare Free / Self-Hosted (MIT), Cloud (SaaS), and Enterprise editions of Trombudo alongside the always-MIT Tromba CLI and high-level platform roadmap.
---

# Editions & Roadmap

Tromba and Trombudo follow an open-core friendly approach:

- **Tromba CLI** is and will remain **MIT-licensed** forever — full local, offline, and CI functionality with no dependency on the portal.
- **Trombudo** is currently **MIT-licensed** for self-hosting. As the platform grows, managed **Cloud** hosting and advanced **Enterprise** governance capabilities may be offered under a commercial license or subscription. Existing MIT-licensed releases will always remain MIT.

## Editions Comparison

| Capability | Free / Self-Hosted (MIT) | Cloud (SaaS) | Enterprise (Commercial) |
| :--- | :--- | :--- | :--- |
| **Status** | Available now | Planned (Beta / Waitlist) | Planned (Contact us) |
| **Tromba CLI** (`scan`, `fix`, `why`, `licenses`, `org`, TUI) | Included (always MIT) | Included (always MIT) | Included (always MIT) |
| **Offline mode & 10 report formats** (SARIF, CycloneDX SBOM+VEX, HTML, CSV) | Included | Included | Included |
| **Core Portal** (projects, scan upload, executive dashboard) | Self-hosted | Managed multi-tenant | Dedicated or air-gapped |
| **Governance & Approvals** (suppression review, audit log) | Single instance | Multi-team / per org | Multi-org + custom workflows |
| **SLA Engine, War Room & Watchlist** (NVD, ENISA EUVD, KEV) | Included in self-host | Managed history & retention | Extended retention + SLA |
| **AI PR Review & Developer Triage** | Bring your own key (BYOK) | Monthly quota included | High quotas / private LLM |
| **Formal Reports** (`/reports` PDF/HTML/CSV/NOTICE) | Local retention | Extended cloud retention | Compliance archive |
| **Operations, Backups & Support** | Community (GitHub) | Automated backups & updates | SSO/OIDC, priority SLA & assisted setup |

## High-Level Roadmap

### Phase 1 — Open Foundation (Current)
- Standalone Tromba CLI (MIT) with NativeAOT binaries, CI templates, SBOM+VEX, reachability, and license curation.
- Open-source Trombudo portal (MIT) for self-hosting: projects, scan ingestion, SLA engine, War Room, Watchlist, reporting, and developer AI triage.
- Transparent licensing notice across both repositories.

### Phase 2 — Trombudo Cloud (Next)
- Managed multi-tenant hosting with automated backups, upgrades, and monitoring.
- Team onboarding, usage quotas, and included AI triage/PR review allowances.
- Waitlist validation with early-adopter .NET / npm teams.

### Phase 3 — Enterprise Governance (Later)
- SSO/OIDC integration, advanced RBAC, and multi-org administration.
- Dedicated or air-gapped deployment packages with formal compliance archives.
- Priority support SLAs and assisted CI/Azure DevOps onboarding.

## Licensing & Architecture Boundary

Future commercial, managed-service, or multi-tenant orchestration code is kept isolated from the core portal (`backend/`, `frontend/`, and `cli/`) — for example under `operator/`, `deploy/`, or dedicated extension packages — so the MIT boundary stays clear and auditable. Existing MIT-licensed releases of Tromba and Trombudo always remain MIT.

## Contact

For Trombudo Cloud waitlist access, Enterprise inquiries, or general questions, email [info@tromba.dev](mailto:info@tromba.dev).
