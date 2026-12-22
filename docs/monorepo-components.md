# Monorepo Components

A repository remains a single project in Tromba Portal. Each manifest discovered by the CLI (`.csproj`, `package.json`, or standalone `packages.config`) is tracked as a **component** inside that project, grouped under its `.sln`/`.slnx` solutions or npm workspace root.

## Classification & Overrides

Every component has a classification: `Production`, `Test`, or `DevOnly`.

- **CLI suggestion:** Each scan supplies `suggestedClassification` and `suggestedReason` (e.g., `msbuild IsTestProject`, `test path pattern`, `dev-only path pattern`, `devDependencies only`, or `default`). Unknown values fall back safely to `Production` with a warning.
- **Portal override (`Auditor` / `Admin`):** Call `PUT /api/v1/projects/{id}/components/classification` with `componentIds`, `classification` (`Production`, `Test`, `DevOnly`, or `null` to clear), and a required `reason` (1–1000 chars when setting). Every changed component writes a `ProjectComponent.ClassificationChanged` audit row.
- **Effective classification:** `ClassificationOverride ?? SuggestedClassification`. Rescans update suggestions and never overwrite portal overrides. Reactivating a previously removed component restores its override.

## Attribution of Shared Dependencies

Findings remain deduplicated by `(ProjectId, PackageId, ExternalId)`. When multiple active components resolve the same package version, the portal links that single finding to every component resolving it (`FindingComponents`, with `IsDirect` per component).

- `GET /api/v1/projects/{id}/components` returns all components with package counts, per-component open finding counts (a shared finding counts in each component using it), and solution groupings.
- `GET /api/v1/projects/{id}/findings` and `GET /api/v1/findings` accept `componentId` (comma list), `solution`, and `nonProduction` (`include` | `exclude` | `only`), and return `isNonProduction`, up to 5 `components` (direct first), and `componentCount`.
- `GET /api/v1/projects/{id}/findings/{findingId}/components` returns the full uncapped list of components and their `solutionPaths`.
- `GET /api/v1/projects/{id}/dependencies` accepts `componentId` and returns `componentCount`.

## Partial Scans & Legacy Refusal

- **Partial coverage (`scanRoot != ""`):** Only components under `scanRoot` (and components reported by the scan) are updated; components and findings outside coverage stay untouched. `ProjectDependencies` is rebuilt as the union over active components.
- **Legacy scans without components:** Once a project has any active component other than `Unattributed`, a scan without `components[]` is recorded (`201`, `defaultBranchUpdated: false`) with a warning and leaves the baseline untouched so older CLIs cannot wipe out-of-folder inventory.
- **Legacy scans on a project without components:** Each ecosystem the scan reports is replaced. If the baseline has packages for an ecosystem and the scan reports none (for example an npm-only scan of a .NET and npm repository), those packages stay, their findings are held open as unconfirmed, and the upload returns a warning. If the repository really dropped that ecosystem, run a component-aware scan from the repository root to clear it.
- **Moving from `Unattributed`:** Projects with existing inventory before monorepo components start with one `Unattributed` (`Production`) component. Running a component-aware scan from the repository root (`scanRoot: ""`) replaces `Unattributed` (marking it `Removed`) with the real components.

## SLA & Health Score Exclusion (KEV Included)

A finding is marked `isNonProduction = true` when it has at least one active component link and **every** linked component is `Test` or `DevOnly`. Mixed usage (at least one `Production` component) or unlinked findings are always `Production`.

- **Default (`SlaIncludesNonProduction = false`):** Non-production findings remain visible in finding lists and reports, but are excluded from SLA (**KEV included** — no KEV exception), excluded from SLA metrics and MTTR (`excludedNonProduction` in `GET /api/v1/sla/metrics`), excluded from `SlaAlerts`, and excluded from project/dashboard/badge health scores. Their SLA status is `Excluded`.
- **Per-repository opt-in (`Admin`):** Set `slaIncludesNonProduction: true` via `PUT /api/v1/projects/{id}` (audited in `Project.Updated` with from/to values and affected open findings). Turning it on — or reclassifying a component to `Production` — starts a fresh SLA clock at the transition time (`SlaCountedSince`), never backdated to `FirstSeenAt`.
