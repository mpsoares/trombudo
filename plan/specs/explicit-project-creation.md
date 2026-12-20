# Explicit Portal Project Creation (`ING-02`, `CLI-03`)

Status: built
Scope: `[backend]` `[frontend]` (generated `schema.d.ts` only) `[cli]`
Depends on: decision `PROJ-CREATE` in `plan/DECISIONS.md`; `ING-02` lands before `CLI-03` (shared `portal-contract` lock)
Locks: `ING-02`: `portal-contract`, `openapi-client`. `CLI-03`: `portal-contract`, `cli-flags`
Contract impact: yes: `POST /api/v1/scans` (request field `createProject`, response field `projectCreated`, new `404`). Notes: `contracts/YYYY-MM-DD-explicit-project-creation-portal.md` (`ING-02`) and `contracts/YYYY-MM-DD-explicit-project-creation-cli.md` (`CLI-03`). `GET /api/v1/policy` and `POST /api/v1/projects/{slug}/reachability` are unchanged.

**Baseline (2026-12-19, `main` at `d095405`):**

* **Portal, implicit creation.** `ScanIngestionService.IngestAsync` (`backend/src/Modules/Ingestion/Services/ScanIngestionService.cs`) looks the project up by normalized slug and, when none exists and the API key is global, creates one from `ProjectSlug`, `ProjectName`, `DefaultBranch` and `RepositoryUrl` in the scan body. It writes **no** audit row. A project-scoped key never creates: a missing project returns `403` ("This API key is not authorized for the requested project.").
* **Portal, explicit creation already exists.** `POST /api/v1/projects` (`RequireAdmin`, `ProjectManagementEndpoints.CreateProjectAsync`) creates a project, writes `Project.Created` to `AuditLogs` and returns `409` on a duplicate slug. The admin console (`/admin/projects`) exposes it.
* **Portal, other CLI surfaces.** `GET /api/v1/policy?project=<slug>` returns `404` ("Project not found") for an unknown slug (`PolicySyncEndpoints.cs`). `POST /api/v1/projects/{slug}/reachability` returns `404` for an unknown slug (`ReachabilityIngestionService`). Neither creates anything.
* **CLI, slug resolution.** `PortalContext.Resolve` (`cli/src/Tromba.Core/Portal/PortalClient.cs`) takes the slug from the first non-empty of: `--portal-project`, `TROMBA_PORTAL_PROJECT`, `GITHUB_REPOSITORY`, `CI_PROJECT_PATH`, then the project name chain (`BUILD_REPOSITORY_NAME`, `CI_PROJECT_NAME`, repo part of `GITHUB_REPOSITORY`, **the target directory's name**, `default-project`), normalized by `NormalizeSlug`. Outside CI, a scan of a monorepo subfolder therefore resolves to the subfolder's name.
* **CLI, policy sync.** `PortalClient.FetchPolicyAsync` treats `404` on the project policy as "first-ever scan for a new project slug" and silently (verbose only) falls back to the global policy. `PortalClient.ProbeAsync` (`tromba doctor`) reports `project "<slug>" will auto-register on first scan`.
* **CLI, upload and exit codes.** `PortalClient.PushScanAsync` turns any non-success into a degraded warning; with `--portal-strict` / `TROMBA_PORTAL_STRICT` the pipeline returns `Fatal("PORTAL_SYNC_ERROR" | "PORTAL_UPLOAD_ERROR", …)`, exit `2` (`ExitCodes.OperationalError`, `cli/src/Tromba.Core/Model/Constants.cs`).
* **Tests relying on implicit creation.** Integration tests under `backend/tests/TrombaPortal.IntegrationTests/` post scans for new slugs (`ScanIngestionTests`, `IngestIntegrityTests`, `AssessmentMetadataIngestionTests`, `LicenseEvidenceIngestionTests`, `FindingReachabilityTests`, `SuppressionRuleStatusTests`, `IngestionReadEndpointsTests`, `LocalAuthTests`, `Phase3ProjectManagementTests`). CLI: `cli/tests/Tromba.Tests/Http/PortalIntegrationTests.cs`.

## 1. Objective

The CLI creates a portal project whenever it uploads a scan for a slug the portal does not know. In a monorepo, running `tromba` in a subfolder (outside CI, where the slug falls back to the directory name) creates a new, unwanted project next to the repository's real one, and any typo in `--portal-project` does the same. Project creation becomes **explicit**: a scan upload never creates a project unless the caller asks for it (`--portal-create-project` on the CLI, `createProject: true` on the wire) with a global API key. Otherwise a missing project is a clear, named error (`404`, `PORTAL_PROJECT_NOT_FOUND`) that says how the slug was derived and how to fix it. The portal enforces the rule itself, so existing CLI versions stop creating projects as soon as the portal is upgraded, without waiting for a CLI release (`CLI-REL`).

## 2. Scope

* **Allowed (`ING-02`):** `backend/src/Modules/Ingestion/**` (contracts, `ScanIngestionService`, `ScanIngestionEndpoints`, a new `IngestionOptions`), `backend/src/TrombaPortal.Api/appsettings*.json` (the new key), `backend/tests/**`, `frontend/src/api/schema.d.ts` (regenerated, never hand-edited), `docs/project-creation.md` (new), `docs/README.md`, `docs/admin-console.md`, the portal contract note, its `plan/TODO.md` row and locks.
* **Allowed (`CLI-03`):** `cli/src/Tromba.Core/Portal/PortalClient.cs`, `cli/src/Tromba.Core/Scanning/ScanOptions.cs`, `cli/src/Tromba.Core/Scanning/ScanPipeline.cs` (portal sync/upload blocks only), `cli/src/Tromba.Cli/ArgParser.cs`, `HelpText.cs`, `DoctorCommand.cs` (env var list and probe wording), `cli/tests/**`, `cli/docs/**` (a portal section), the CLI contract note, its `plan/TODO.md` row and locks.
* **Forbidden:** changing the slug derivation order or `NormalizeSlug` (see §11); `GET /api/v1/policy` and the reachability upload; `POST /api/v1/projects` semantics; API key model or auth policies; any migration (none is needed); the other side of the contract without holding `portal-contract`.
* **Non-goals:** per-key "may create projects" permission; monorepo sub-project slugs; handling of archived projects on ingest (unchanged); a CLI command that only creates a project without scanning.

## 3. Rules

### 3.1 Portal (`ING-02`)

1. `CreateScanRequest` gains `bool? CreateProject` (JSON `createProject`), optional, last positional parameter, default `null`.
2. Project lookup is unchanged (trimmed, lower-cased slug). Decision table for `POST /api/v1/scans`:

   | Project exists | API key | `createProject` | Result |
   | :--- | :--- | :--- | :--- |
   | yes | global, or scoped to it | any | ingest as today; `createProject` ignored, no warning |
   | yes | scoped to another project | any | `403` as today |
   | no | scoped | any | `403` as today (a scoped key can never create) |
   | no | global | `true` | create, audit, ingest; `201` with `projectCreated: true` |
   | no | global | `false` | `404 project_not_found`; nothing written |
   | no | global | absent (`null`, CLI before `CLI-03`) | `Ingestion:ImplicitProjectCreation` `true`: create as for `true`, plus the deprecation warning in rule 6. `false` (default): `404 project_not_found` |

3. The `404` is a `ProblemDetails`: `status: 404`, `title: "Project not found"`, `detail: "Project '<slug>' does not exist. Create it in the portal (Admin > Projects, or POST /api/v1/projects) or upload with createProject=true (tromba --portal-create-project) using a global API key."`, extension `code: "project_not_found"`, extension `projectSlug: "<slug>"`. The transaction is rolled back; no `Project`, `Scan`, `Package` or audit row is written. Validation (`400`) still runs first, so a malformed body never reaches the lookup.
4. A project created by ingest is built exactly as today (`Name = projectName ?? slug`, `DefaultBranch = requestedDefaultBranch ?? "main"`, `ProtectedBranches = [DefaultBranch]`, `RepositoryUrl`, `CreatedAt`) **and** writes an `AuditLogs` row `Project.Created` (same action name as `POST /api/v1/projects`), actor = the API key principal name (`apikey:<name>`), entity `Project`/`<id>`, details `{ Slug, Name, DefaultBranch, ProtectedBranches, Source: "scan-ingest", ApiKeyId }`.
5. `CreateScanResponse` gains `bool ProjectCreated` (JSON `projectCreated`), last positional parameter, default `false`; `true` only when this request created the project.
6. A project created through the legacy path (rule 2, last row, setting `true`) adds to `warnings[]`: `"Project '<slug>' was created implicitly because this client did not send createProject. Implicit creation is deprecated and off by default; upgrade the CLI and pass --portal-create-project."`
7. Concurrent creation: if two uploads with `createProject: true` race on a new slug, the loser's insert hits the unique slug index. It must not return `500`: catch the unique violation (`PostgresErrorCodes.UniqueViolation`, as `CreateProjectAsync` does), roll back, re-read the project once and ingest into it with `projectCreated: false`. A second failure returns `409` `ProblemDetails` (`title: "Duplicate project"`).
8. Configuration: `Ingestion:ImplicitProjectCreation` (bool, default `false`), bound to a new `IngestionOptions` (`SectionName = "Ingestion"`) registered in `IngestionModule`. Env form `Ingestion__ImplicitProjectCreation`. It only affects requests **without** `createProject`; an explicit `false` is never overridden. It exists for the migration window and is removed by a follow-up (§11).
9. The endpoint declares `.ProducesProblem(StatusCodes.Status404NotFound)` and `.ProducesProblem(StatusCodes.Status409Conflict)` so the OpenAPI document and `schema.d.ts` reflect them.

### 3.2 CLI (`CLI-03`)

1. New flag `--portal-create-project` (bool, no value) and env `TROMBA_PORTAL_CREATE_PROJECT` (truthy per `ScanPipeline.IsTruthy`), stored as `ScanOptions.PortalCreateProject` and `PortalContext.CreateProject`. It is **not** readable from a committed config file (`.tromba` / `config.v1.schema.json`): a config file in a subfolder would recreate the bug. Without a portal URL it is ignored, like the other `--portal-*` overrides.
2. `PortalContext` records where the slug came from: `ProjectSlugSource`, one of `--portal-project`, `TROMBA_PORTAL_PROJECT`, `GITHUB_REPOSITORY`, `CI_PROJECT_PATH`, `BUILD_REPOSITORY_NAME`, `CI_PROJECT_NAME`, `directory name`, `default`. The resolution order itself does not change.
3. Policy sync (`FetchPolicyAsync`), project policy returns `404`:
   * **with** `CreateProject`: fall back to the global policy as today (verbose: `portal project "<slug>" not found; it will be created on upload (--portal-create-project)`), and mark the context `ProjectMissing = true`.
   * **without** `CreateProject`: fetch the global policy as today so local evaluation stays correct, mark `ProjectMissing = true`, and return the warning `portal project "<slug>" not found (slug from <ProjectSlugSource>); the scan will not be uploaded. Create the project in the portal, pass the right slug with --portal-project, or rerun with --portal-create-project`. Under `--portal-strict` the pipeline returns `Fatal("PORTAL_PROJECT_NOT_FOUND", <baseUri>, …)` before scanning, exit `2`.
4. Upload (`PushScanAsync`): the request always carries `createProject` (`true` with the flag, otherwise `false`), so a new CLI is explicit against any portal. When `ProjectMissing` is set and the flag is absent, the CLI **does not upload** (client-side guard; it also protects against a portal older than `ING-02`, which would still create). The warning from rule 3 stands; no second warning.
5. Upload response `404` with `code: "project_not_found"` (project deleted between sync and upload, or policy fetch fell back to cache): same warning text as rule 3; under strict `Fatal("PORTAL_PROJECT_NOT_FOUND", …)`, exit `2`. `404` is not transient and is not retried. Read the `ProblemDetails` `detail` when present and include it, sanitized (`UrlRedaction.SanitizeErrorText`).
6. Upload `403` with the flag set: the existing 403 text gains `; a project-scoped API key cannot create projects, use a global key or create the project in the portal`.
7. Upload `201` with `projectCreated: true`: print to stderr (not verbose-only) `created portal project "<slug>" (<project UI url>)`; `PortalUploadSummary` gains `ProjectCreated`. A missing `projectCreated` (portal before `ING-02`) reads as `false`.
8. Exit codes: no new exit code. Without `--portal-strict` a missing project is a warning and the exit code is the scan's own (`0`/`1`/`2`), consistent with every other degraded portal path. With `--portal-strict` it is `2`, code `PORTAL_PROJECT_NOT_FOUND`.
9. `tromba doctor --portal-url …` (`ProbeAsync`): project policy `404` yields `Status: "warn"`, `ProjectExists: false`, summary `project "<slug>" not found on the portal (slug from <ProjectSlugSource>); scans will not upload until it exists`, `NextStep: "Create it in the portal (Admin > Projects), pass --portal-project <existing-slug>, or run one scan with --portal-create-project using a global API key."`. `TROMBA_PORTAL_CREATE_PROJECT` is added to `DoctorCommand.RuntimeEnvVars`.
10. Help text (`HelpText.cs`, PORTAL section): `--portal-create-project   Create the Portal project if it does not exist (global API key only; or TROMBA_PORTAL_CREATE_PROJECT=true). Without it, a scan for an unknown project is not uploaded.` Also correct the `--portal-project` line to state the real default (`CI repository or target directory name`).

### 3.3 Compatibility (summarized in both contract notes)

| CLI | Portal | Project missing, no flag | Project missing, with flag |
| :--- | :--- | :--- | :--- |
| before `CLI-03` | before `ING-02` | created (today's bug) | n/a |
| before `CLI-03` | `ING-02`, setting `false` | upload `404`: generic degraded warning "HTTP 404"; strict → exit `2` `PORTAL_UPLOAD_ERROR` | n/a: create in the portal, or set the setting `true` temporarily |
| before `CLI-03` | `ING-02`, setting `true` | created, with deprecation warning in `warnings[]` | n/a |
| `CLI-03` | before `ING-02` | not uploaded (client guard, rule 3.2.4); old portal ignores `createProject` (unknown properties are ignored by `ScanRequestReader`) | created by the old portal's implicit path; `projectCreated` absent, reads `false` |
| `CLI-03` | `ING-02` | not uploaded; strict → exit `2` `PORTAL_PROJECT_NOT_FOUND` | created, `projectCreated: true`, audited |

Existing projects are unaffected in every combination.

## 4. Data Model

None. No migration, no new table or column. `Projects.Slug` is already unique (relied on by rule 3.1.7).

## 5. Endpoints

`POST /api/v1/scans` (`RequirePipeline`), changed:

* Request: `CreateScanRequest` + `createProject?: boolean`.
* Response `201`: `CreateScanResponse` + `projectCreated: boolean`.
* New `404` `ProblemDetails` (`code: "project_not_found"`, `projectSlug`), rule 3.1.3.
* New `409` `ProblemDetails` only on a repeated unique violation, rule 3.1.7.
* `400`, `401`, `403`, `415` unchanged.

No other endpoint changes. `POST /api/v1/projects` remains the explicit creation path for people (`RequireAdmin`).

## 6. Background Jobs

None.

## 7. UI

No UI change. `frontend/src/api/schema.d.ts` is regenerated in `ING-02` (`plan/specs/openapi-client-regeneration.md` procedure); the diff must be limited to `createProject`, `projectCreated` and the new response codes on `CreateScan`. The admin console's existing "create a project" action (`/admin/projects`) is the documented onboarding path.

## 8. Audit, Security & Observability

* `Project.Created` is now written for projects created by ingest (rule 3.1.4); previously none was. `Source: "scan-ingest"` distinguishes them from `POST /api/v1/projects`.
* Least privilege: the recommended CI setup is a project created in the portal plus a **project-scoped** key, which can never create projects. Global keys keep the ability, but only on explicit request.
* The `404` detail names only the slug the caller sent; it reveals nothing about other projects (a global key can already list policy for any slug).
* No secret is added. The CLI never prints the API key (unchanged).
* Log (ingest, `Information`): `Project {Slug} created by scan ingest (api key {ApiKeyId}, explicit={Explicit})`; `Warning` once per request on the legacy implicit path.

## 9. Docs to Update

* `ING-02`: new `docs/project-creation.md` (how projects come to exist: portal UI/API, `--portal-create-project`; the `404`; `Ingestion:ImplicitProjectCreation` and its deprecation; monorepo guidance: always pass `--portal-project` per sub-project), row in `docs/README.md`; one line in `docs/admin-console.md` ("Repositories & Projects": create the project before wiring CI); contract note `contracts/YYYY-MM-DD-explicit-project-creation-portal.md`.
* `CLI-03`: a "Tromba Portal" section in `cli/docs/configuration.md` covering the `--portal-*` flags and env vars, slug resolution order, `--portal-create-project`, and `PORTAL_PROJECT_NOT_FOUND`; contract note `contracts/YYYY-MM-DD-explicit-project-creation-cli.md` (for the upstream maintainers, `MONO-01`).
* `plan/ARCHITECTURE.md`: no change (no module, table, auth mode or job).

## 10. Acceptance Criteria

**`ING-02` (portal):**

1. `ScanIngestionTests`: upload for an unknown slug with a global key and no `createProject` returns `404` with `code == "project_not_found"` and `projectSlug`; no `Projects`, `Scans` or `AuditLogs` row exists afterwards.
2. Same with `createProject: false` → `404`, and with `Ingestion:ImplicitProjectCreation=true` still `404` (explicit `false` wins).
3. `createProject: true`, global key, unknown slug → `201`, `projectCreated == true`, project fields as rule 3.1.4, exactly one `AuditLogs` row `Project.Created` with `Source == "scan-ingest"`.
4. `createProject: true` for an existing project → `201`, `projectCreated == false`, no new audit row, no warning.
5. Absent `createProject` with `Ingestion:ImplicitProjectCreation=true` → `201`, `projectCreated == true`, the rule 3.1.6 warning in `warnings[]`, audit row written.
6. Project-scoped key, unknown slug, `createProject: true` → `403` (unchanged text).
7. Two parallel `createProject: true` uploads for one new slug → both `201`, one `projectCreated == true`, one `false`, one project row.
8. Existing integration tests that post scans for new slugs are updated to send `createProject: true` or to seed the project first; none is deleted or skipped. `dotnet build` and the affected test classes pass.
9. OpenAPI for `CreateScan` lists `404` and `409`; regenerated `schema.d.ts` differs only as §7 says; `npm run typecheck` and `npm run build` pass.

**`CLI-03` (CLI):**

10. `PortalIntegrationTests`: policy `404`, no flag → no `POST /api/v1/scans` is sent; the warning names the slug, its source and the three remedies; exit code is the scan's own.
11. Same with `--portal-strict` → exit `2`, operational error code `PORTAL_PROJECT_NOT_FOUND`, and no scan work after the sync (fail fast).
12. Policy `404` with `--portal-create-project` → upload body has `"createProject": true`; response `projectCreated: true` prints the `created portal project` line.
13. Without the flag, an upload for an existing project carries `"createProject": false`.
14. Upload `404` `project_not_found` → warning (non-strict) or exit `2` `PORTAL_PROJECT_NOT_FOUND` (strict); no retry.
15. `TROMBA_PORTAL_CREATE_PROJECT=true` behaves as the flag; a config file key does not.
16. `PortalContextTests` (or the existing resolve tests): `ProjectSlugSource` is correct for `--portal-project`, `GITHUB_REPOSITORY` and directory-name resolution.
17. `DoctorTests`: unknown project → `warn` with the rule 3.2.9 summary; the old "will auto-register" text is gone.
18. From `cli/`: `dotnet build -c Release` and the affected tests pass.

## 11. Out of Scope / Follow-ups

* **Monorepo sub-project slugs.** In CI the slug comes from `GITHUB_REPOSITORY` / `CI_PROJECT_PATH` / `BUILD_REPOSITORY_NAME`, so every subfolder of a monorepo resolves to the **repository's** slug: a subfolder scan on a protected branch then replaces the repository project's baseline inventory. This spec stops accidental creation but not that overwrite. Specified in `plan/specs/monorepo-components.md` (`COMP-01`, `CLI-04`): the repository stays one project and a sub-folder scan updates only the components under it.
* Remove `Ingestion:ImplicitProjectCreation` (and the `null` branch of rule 3.1.2) once supported CLIs all send `createProject`.
* Per-API-key "may create projects" permission, if global keys prove too broad.
* Ingest into archived projects (today accepted silently) deserves its own rule.

## 12. As Built

ING-02 implements the portal rules and acceptance criteria 1–9, including the default-off compatibility setting, transactional audit, one retry on the project slug index and regenerated API types. See the [portal contract note](../../contracts/2026-12-20-explicit-project-creation-portal.md) and [project creation guide](../../docs/project-creation.md).

CLI-03 implements criteria 10–18 in the bundled CLI. Policy sync records a missing project separately from policy availability, so even a cached global policy cannot re-enable upload after a project `404`. Without explicit creation, strict scans stop with `PORTAL_PROJECT_NOT_FOUND`. The CLI sends `createProject` on every upload and reports confirmed creation on stderr. See the [CLI contract note](../../contracts/2026-12-20-explicit-project-creation-cli.md) and [portal configuration](../../cli/docs/configuration.md#tromba-portal).
