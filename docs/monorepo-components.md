# Monorepo Components

A repository remains a single project in Tromba Portal. Each manifest discovered by the CLI (`.csproj`, `package.json`, or standalone `packages.config`) is tracked as a **component** inside that project, grouped under its `.sln`/`.slnx` solutions or npm workspace root.

## Classification & Overrides

Every component has a classification: `Production`, `Test`, or `DevOnly`.

- **CLI suggestion:** Each scan supplies `suggestedClassification` and `suggestedReason` (e.g., `msbuild IsTestProject`, `test path pattern`, `dev-only path pattern`, `devDependencies only`, or `default`). Unknown values fall back safely to `Production` with a warning.
- **Portal override (`AppSecAuditor` / `Auditor` / `Admin`):** Call `PUT /api/v1/projects/{id}/components/classification` with `componentIds`, `classification` (`Production`, `Test`, `DevOnly`, or `null` to clear), and a required `reason` (1–1000 chars when setting). Every changed component writes a `ProjectComponent.ClassificationChanged` audit row.
- **Effective classification:** `ClassificationOverride ?? SuggestedClassification`. Rescans update suggestions and never overwrite portal overrides. Reactivating a previously removed component restores its override.

## Attribution of Shared Dependencies

Findings remain deduplicated by `(ProjectId, PackageId, ExternalId)`. When multiple active components resolve the same package version, the portal links that single finding to every component resolving it (`FindingComponents`, with `IsDirect` per component).

- `GET /api/v1/projects/{id}/components` returns all components with package counts, per-component open finding counts (a shared finding counts in each component using it), solution groupings, and `groups`: per solution or npm workspace, the number of components and of open findings, where a shared finding counts once. An empty group path means neither.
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

## Portal UI

Monorepo components are integrated across the Project detail page and SLA Analytics:

- **Components tab:** Every .NET project and npm package in the repository, grouped by solution or npm workspace. The Overview tab links to it.
  - Search by name, path or solution, and filter by type, kind and status. Group totals count a finding once, even when several components share it; they are hidden while a filter hides part of the group.
  - Open a component to see its type, where that type comes from, its findings and its packages. The address (`?tab=components&component=<id>`) can be shared.
  - **Fix a wrong type:** `AppSecAuditor`, `Auditor` and `Admin` use **Change type** on one component or on a selection to set `Production`, `Test` or `Dev-only`, or to clear an override. A reason is required when setting a type and is kept in the audit log; the dialog says how many open findings are linked and what happens to SLA. The other roles see the tab read-only.
  - **Production by default** lists the components the CLI called Production only because it found no sign of a test or dev-only project. Start there when looking for mistakes.
- **Findings tab (`List | By component`):**
  - Switch between the flat **List** view and the **By component** tree view (persisted in the URL query via `view=list|tree`).
  - **List view:** Filter by one or more components using the searchable solution-grouped **Component** multi-select and the **Non-production** selector (`Include`, `Exclude`, `Only`). Each row shows a **Components** column (up to two classification-coloured path chips plus `+N`), and rows excluded from SLA display an `Excluded from SLA` badge.
  - **By component view:** Collapsible tree grouped by solution path (or npm workspace root), with `Unattributed` pinned at the top with a hint to run a root scan and `No solution` last. Expanding a solution uses already-loaded `/components` metadata with no extra API call; expanding a component lazily loads paged findings for that component and reuses the finding drawer and suppression workflow.
- **Finding drawer:** Displays the full **Components** list from `GET /api/v1/projects/{id}/findings/{findingId}/components` (path, solution paths, effective classification, Direct/Transitive) and an SLA status banner explaining when a finding is excluded as non-production or counted because the repository opt-in is enabled.
- **Dependencies tab:** Adds the same searchable solution-grouped **Component** multi-select to filter the package inventory by component.
- **Settings tab:**
  - **SLA for test and dev-only components:** Per-repository toggle (`Admin` editable with open-finding impact confirmation; read-only for all other roles).
- **SLA Analytics (`/sla`):** Shows a footnote under the KPI cards reporting how many open findings are excluded as test or dev-only (`excludedNonProduction`).
