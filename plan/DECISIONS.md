# DECISIONS.md — Tromba Portal

Owner decisions that specs and code cite by ID. One entry per decision; append, never rewrite. When a decision is reversed, add a new entry and mark the old one `superseded by <ID>`. Background and discussion: `plan/archive/TODO-2026-12.md`.

| ID | Date | Decision |
| :--- | :--- | :--- |
| `ENV` | 2026-12-17 | The Docker UAT stack (`http://127.0.0.1:5173`) is also the local dev environment. Only the owner uses it; it may be destroyed and recreated with its data. Integration tests may use it or a disposable database. Loopback-only. |
| `A1` | 2026-12-17 | `plan/` is versioned; WIP is committed on branches. Done. |
| `A3` | 2026-12-17 | Compose binds to `127.0.0.1`, the bootstrap API key is gated to Development, the JWT audience is guarded. Done. |
| `A4` | 2026-12-17 | Each project defines its protected branches. Only a scan of a protected branch moves the baseline. A client-sent `DefaultBranch` only seeds a new project and never changes an existing one. |
| `A5` | 2026-12-17 | Ingest is a tolerant reader: unknown enum values become the safest value or are dropped, never a `400`, and are reported in `warnings[]`. |
| `A6` | 2026-12-17 | Outbox: one row per destination, HTTP outside any transaction, retry-safe Azure DevOps work items, visible dead letters. **Teams is not extended** (incoming webhooks are being retired); existing Teams settings are legacy. |
| `A7` | 2026-12-17 | The Azure DevOps PAT is encrypted at rest (Data Protection) and never returned; organization URLs must be `https://`. |
| `B1` | 2026-12-17 | Reachability verdicts persist until the analysed revision changes; async upload via `POST /api/v1/projects/{slug}/reachability`, sharing one normaliser with scan ingest. |
| `B2` | 2026-12-17 | The CLI sends `License` per package (kept on the project dependency row). The portal may enrich licenses separately on the shared package row. `P4-07` CLI evidence (obligations, curation history, texts) stays frozen. |
| `B3` | 2026-12-17 | Package approvals: bulk and filtered audit records plus an explicit blacklist. Needs the CLI to read `blacklistedPackages[]` and the per-project license fix first. |
| `B4` | 2026-12-17 | **Open.** Watchlist feed source: KEV only, or KEV plus NVD keyword search. Decide before `P4-10` feed sync is specified. |
| `B5` | 2026-12-17 | The portal owns package health for the stored SBOM (registry metadata, no CLI feed) and may later deny a package on health. |
| `B6` | 2026-12-17 | Entra ID browser sign-in is deferred until an Azure app registration exists. Interactive sign-in is local accounts (`AUTH-01`); `Dev` auth stays loopback-only. |
| `MONO-01` | 2026-12-18 | The CLI lives under `cli/` as a one-way pull of `mpsoares/tromba`. No backporting; contract changes get a note in `contracts/`. |
| `CLI-REL` | 2026-12-19 | The CLI is released only from upstream `mpsoares/tromba`; this repository has no CLI release job. |
| `PROJ-CREATE` | 2026-12-19 | A scan upload never creates a portal project implicitly. Creation is explicit: the portal (UI or `POST /api/v1/projects`), or the CLI's `--portal-create-project` with a global API key. Spec: `plan/specs/explicit-project-creation.md`. |
| `MONO-COMP` | 2026-12-19 | A repository stays one portal project. Each manifest the CLI finds (`.csproj` grouped by `.sln`, npm `package.json`) is a component classified `Production`, `Test` or `DevOnly`; the CLI suggests, a portal override wins and survives rescans (audited). One finding per package vulnerability lists every component using it. Test and dev-only findings stay visible but leave SLA and metrics. A sub-folder scan updates only its components. Spec: `plan/specs/monorepo-components.md`. |
| `MONO-COMP-SLA` | 2026-12-19 | Findings used only by test or dev-only components do not count toward SLA, SLA metrics or the health score by default, KEV included (no KEV exception). A per-repository setting (on the portal project, never per component) counts them again. `Auditor` and `Admin` may reclassify components. Spec: `plan/specs/monorepo-components.md` §3.5. |
| `OBS-DEMO` | 2026-12-20 | The local Docker demo includes the standalone Aspire Dashboard as its OpenTelemetry viewer, in the optional compose profile `observability`. Services export OTLP straight to it; no OTel Collector. Unsecured and loopback-only; telemetry is in memory and lost on restart. Not a production observability stack. Task `OBS-02`. |
