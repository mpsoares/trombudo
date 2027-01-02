# IDE Security Integration (`IDE-01`, `IDE-02`, `IDE-03`, `IDE-04`)

Status: partial
Scope: `[backend]` `[cli]` `[ide]` `[docs]`
Depends on: `AUTH-04`, `AI-14`, `AI-15`, `AI-16`, `AI-17`, `CLI-05`, `PKG-GATE`, `PORTAL-WINS`, `IDE-REPOS`
Locks: `portal-contract`, `cli-flags` (claimed per task when built; no `migrations` or `openapi-client` lock required)
Contract impact: yes: `IDE-01` permits `UserPat` (`Authorization: Bearer tromba_pat_*`) on existing read-only policy routes `GET /api/v1/policy` and `POST /api/v1/policy/packages` in `contracts/README.md` (add note `contracts/YYYY-MM-DD-ide-policy-pat.md`). No new Portal endpoints or breaking DTO changes.

**Baseline (2027-01-02, `main` at `e8e2518`):**
* `cli/src/Tromba.Core/Render/ManifestLocator.cs` maps findings to 1-based lines in `.csproj`, `Directory.Packages.props`, `package.json`, and lockfiles.
* `cli/src/Tromba.Core/Fix/FixPlanner.cs`, `FixExecutor.cs`, and `AiFixOrchestrator.cs` provide deterministic manifest upgrades, read-only AI local-diff security checks (`AiFixPhaseResult.LocalFindings`), budgeted AI patch proposals, and verified rollback.
* `cli/src/Tromba.Core/Render/` renders `interactive-html`, `html`, `suppressions-html`, `sarif`, `markdown`, `action-md`, `cyclonedx-json`, `csv`, and `json`.
* `backend/src/TrombaPortal.Api/Auth/AuthExtensions.cs` registers `AuthPolicies.RequirePolicyRead` for `GET /api/v1/policy` (`PolicySyncEndpoints.cs`) and `POST /api/v1/policy/packages` (`PackagePermissionEndpoint.cs`), currently excluding `UserPat` via `NotUserPatRequirement`.
* `.github/workflows/cli-release.yml` publishes NativeAOT binaries for Windows (`win-x64`, `win-arm64`) and Linux (`linux-x64`, `linux-arm64`) with `SHA256SUMS`.

## 1. Objective

Bring Tromba's dependency vulnerability, license governance, deterministic upgrade, on-demand AI diff security review, and local reporting capabilities directly into developers' editors — starting with **VS Code** and **JetBrains Rider** — without duplicating scanning or policy logic across IDEs. A single NativeAOT Language Server (`tromba lsp`) inside `cli/` powers thin IDE extensions over standard LSP (JSON-RPC 2.0 over stdio), keeping offline capability, `PORTAL-WINS` / `PKG-GATE` parity, and user-PAT security boundaries intact.

## 2. Scope & Build Order

| Task | Scope | Allowed changes | Locks |
| :--- | :--- | :--- | :--- |
| **IDE-01** | `[backend]` `[cli]` `[docs]` | `AuthExtensions.cs`, `AuthConstants.cs`, Governance/Auth tests, `cli/src/Tromba.Core/Portal/` PAT support for policy reads, `contracts/` note, docs | `portal-contract` |
| **IDE-02** | `[cli]` `[docs]` | `cli/src/Tromba.Core/Render/ManifestLocator.cs` (column spans), new `cli/src/Tromba.Core/Lsp/` & `cli/src/Tromba.Cli/LspCommand.cs`, `ArgParser.cs`, `CliApp.cs`, CLI unit/LSP tests, docs | `cli-flags` |
| **IDE-03** | external (`mpsoares/tromba-vscode`) | Separate public repo `mpsoares/tromba-vscode` (own `AGENTS.md`, `plan/`, `specs/`, `TODO.md`): TypeScript extension (`vscode-languageclient`, TreeViews, SecretStorage, native diff preview, report webview/export), CI & Marketplace publishing | none |
| **IDE-04** | external (`mpsoares/tromba-rider`) | Separate public repo `mpsoares/tromba-rider` (own `AGENTS.md`, `plan/`, `specs/`, `TODO.md`): Kotlin IntelliJ Platform plugin (native Rider LSP API, PasswordSafe, Tool Window, native diff preview, report export), CI & JetBrains Marketplace | none |

* **Allowed:** Paths listed per task above. `IDE-01` and `IDE-02` stay in `trombudo`; `IDE-03` (`mpsoares/tromba-vscode`, built first) and `IDE-04` (`mpsoares/tromba-rider`) live in dedicated public repositories communicating with `tromba lsp` strictly over stdio.
* **Forbidden:** Referencing `cli/` from `backend/` or `frontend/` (or vice versa); relaxing `NotUserPatRequirement` on mutating, admin, triage, scan upload (`POST /api/v1/scans`), or `POST /api/v1/policy/sync` endpoints; persisting source code, diffs, or AI patches in the Portal; modifying CI gate defaults or SLA/CRA records.
* **Non-goals (explicitly out of scope for v1):** Real-time as-you-type SAST / custom code analyzers; automatic background execution of `dotnet restore`, `npm install`, or build scripts; uploading scans from the IDE to Portal project baselines; Visual Studio (Windows) or Neovim packaging (supported implicitly by `tromba lsp`, packaged later).

## 3. Rules

### 3.1 Portal Auth & Policy Reads (`IDE-01`)

1. **Read-only PAT policy access:** Remove `NotUserPatRequirement` from `AuthPolicies.RequirePolicyRead` only. Keep `PasswordChangeCompletedRequirement`, live `UserPatAuthenticationHandler` checks (`IsActive`, `ExpiresAtUtc`, `RevokedAtUtc`, live `Role`), and the existing role allowlist (`Pipeline`, `Dev`, `LicenseAuditor`, `AppSecAuditor`, `Auditor`, `Admin`).
2. **Strict least privilege:** Every other user policy (`RequireDev`, `RequireSession`, `RequireTokenManagement`, `RequireAdminTokenManagement`, `RequireAiReviewTriage`, `RequireLicenseAuditor`, `RequireAppSecAuditor`, `RequireAnyAuditor`, `RequireAdmin`) MUST retain `NotUserPatRequirement`. `RequirePipeline` (`POST /api/v1/scans`, `POST /api/v1/policy/sync`, `POST /api/v1/projects/{slug}/pr-reviews`, etc.) MUST remain `AuthSchemes.ApiKey`-only.
3. **CLI token routing:** When calling `GET /api/v1/policy` or `POST /api/v1/policy/packages`, `PortalClient` / `PortalPackageCheck` accept `TROMBA_USER_TOKEN` (`Authorization: Bearer tromba_pat_*`) when `TROMBA_API_KEY` is unset. `TROMBA_API_KEY` continues to take precedence for CI pipelines. Never send `TROMBA_API_KEY` to AI Fix routes, and never send `TROMBA_USER_TOKEN` to `POST /api/v1/scans` or `POST /api/v1/policy/sync`.
4. **Offline & unreachable fallback:** Preserve `PKG-GATE` / `PORTAL-WINS` fallback semantics — if the Portal is unreachable or unconfigured, `tromba lsp` falls back cleanly to cached Portal policy (if present) or local `.tromba/licenses.yaml` + `.tromba/suppressions.yaml`, surfacing connection status to the IDE without crashing diagnostics.

### 3.2 Language Server Protocol Engine (`IDE-02`)

`tromba lsp` runs as a single long-lived process per workspace over `stdin`/`stdout` (LSP JSON-RPC 2.0 with `Content-Length` framing; all diagnostic logs go to `stderr` or LSP `window/logMessage`).

1. **NativeAOT-safe transport:** Implement JSON-RPC framing and the minimal LSP message subset (`initialize`, `initialized`, `shutdown`, `exit`, `workspace/didChangeConfiguration`, `workspace/didChangeWatchedFiles`, `textDocument/didOpen`, `textDocument/didSave`, `textDocument/publishDiagnostics`, `textDocument/hover`, `textDocument/codeAction`, `workspace/executeCommand`, plus `$/cancelRequest`) using source-generated `System.Text.Json`. Do not introduce reflection-heavy LSP frameworks that break NativeAOT trimming.
2. **Column-accurate manifest spans:** Extend `ManifestHit` in `ManifestLocator.cs` with optional 0-based `StartColumn` and `EndColumn` (falling back to full-line span if unavailable) for:
   * `.csproj` `<PackageReference Include="..." Version="..." />`
   * `Directory.Packages.props` `<PackageVersion Include="..." Version="..." />`
   * `packages.config` `<package id="..." version="..." />`
   * `package.json` dependency key/version entries
   * Committed lockfiles (`packages.lock.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`) for transitive packages
3. **Inline dependency & license diagnostics (`publishDiagnostics`):**
   * Re-scan on workspace open and debounced (`500 ms`, configurable) on save/change of manifests, lockfiles, restore outputs (`obj/project.assets.json`), or `.tromba/*` config files. Cancel any superseded in-flight scan cleanly.
   * Reuse the existing per-user advisory cache (`tromba cache`) so incremental re-scans complete in sub-second time when advisories are warm.
   * Never invoke `dotnet restore`, `npm`, `pnpm`, `yarn`, or `dotnet build` automatically. If a `.csproj` or `package.json` is newer than its corresponding `obj/project.assets.json` or lockfile, emit a custom notification `tromba/workspaceState` (`staleInventories[]`) so the IDE shows a non-intrusive *"Restore needed to refresh dependency results"* indicator.
   * Diagnostic sources and severity mapping:
     * Source `tromba-vuln`: `Critical`, `High`, or any `KEV` → `Error`; `Medium` → `Warning`; `Low` / `Unknown` → `Information`.
     * Source `tromba-license`: `Denied` (effective Portal policy or local rule) → `Error`; `ReviewRequired` / `Unknown` (when gated) → `Warning`; `Pending` package audit → `Information`.
     * Source `tromba-health` (when enabled): `Malicious` → `Error`; `Deprecated` / `Unlisted` / `Abandoned` / `Typosquat` → `Information` or `Warning`.
     * Suppressed findings: omitted by default or shown as `Hint` with `DiagnosticTag.Unnecessary` when `showSuppressed` is enabled.
     * Transitive vulnerabilities: attach diagnostic to the lockfile entry if present, **and** emit a `relatedInformation` / summary diagnostic on the direct parent declaration in `.csproj` or `package.json` (using `why` paths) so developers immediately see which direct package introduced the risk.
4. **Hover cards (`textDocument/hover`):**
   * Hovering any flagged package declaration renders concise Markdown with: package name & resolved version, CVE/GHSA IDs (linked), severity + CVSS + EPSS + KEV badge, fixed version (if known), effective license & Portal rule reason (`PackagePermissionAnswer.Reason`), package health flags, suppression status/expiry, and top `tromba why` introduction paths.
5. **Quick Fixes & Code Actions (`textDocument/codeAction`):**
   * **Deterministic upgrade:** When `FixPlanner` identifies a safe, editable direct upgrade within configured `maxUpgrade` (`patch` | `minor` | `major`, default `minor`), return a `QuickFix` `CodeAction` containing a standard LSP `WorkspaceEdit` targeting the exact manifest (`*.csproj`, `Directory.Packages.props`, or `package.json`). Mark as preferred when it resolves all findings on that declaration without exceeding `maxUpgrade`. Never silently inject transitive overrides.
   * **Portal deep-link:** When `portalUrl` and `portalProject` are configured, return a `CodeAction` (`tromba.openPortalUrl`) linking directly to the finding or suppression/license review page in the Portal.
   * **AI Fix action:** On any vulnerability or AI local-diff diagnostic (when AI is configured), return a `CodeAction` (`tromba.aiProposeFix`) that triggers the explicit on-demand AI preview flow below.
6. **On-demand AI Diff Checks & AI Fix (`workspace/executeCommand`):**
   * **Strictly on-demand:** AI endpoints MUST NEVER be called on file open, typing, or save. Only explicit user commands invoke AI.
   * `tromba.aiCheckLocalDiff` (arguments: `{ baseRef?: string, source?: "auto" | "portal" | "local-diff" }`):
     * Reuses `AiFixOrchestrator` (`AI-15`–`AI-17`) in **read-only preview mode** (`scope = security`).
     * Checks Portal AI Fix budget (`GET /api/v1/ai-fix/budget`) before collecting source when routed via Portal; respects direct OpenAI-compatible mode when configured; displays sanitized destination and token impact before sending if confirmation is requested.
     * Publishes returned `AiFixLocalFindingItem` findings under diagnostic source `tromba-ai` on the exact changed source files/lines, with `relatedInformation` and proposed `AiFixDiffItem` payload stored in session memory for quick-fix preview.
     * Clears stale `tromba-ai` diagnostics for a file when the user explicitly clears them or runs a fresh check (or marks them stale if the file is edited).
   * `tromba.aiProposeFix` (arguments: `{ scope: "upgrades" | "security", findingId?: string, fileUri?: string, verify?: boolean }`):
     * Returns an `AiFixApprovalRequest` payload (sanitized diffs, destination, model, remaining monthly tokens, local-execution warning) to the IDE.
     * **Explicit approval gate:** `tromba lsp` never writes AI-generated source edits or runs build/test verification until the IDE sends `tromba.aiApplyApprovedFix` with the matching proposal token after the developer reviews the diff in the IDE's native diff editor.
     * Verification & rollback reuse `AiFixOrchestrator` (`AI-16`) unchanged, stripping `TROMBA_USER_TOKEN` and AI keys from child build/test processes.
7. **In-IDE Reporting (`workspace/executeCommand` — `tromba.generateReport`):**
   * Arguments: `{ format: "interactive-html" | "html" | "suppressions-html" | "sarif" | "markdown" | "action-md" | "cyclonedx-json" | "csv" | "json", outputPath?: string, includeAiFindings?: boolean }`.
   * Reuses the current in-memory workspace scan snapshot (or triggers a fresh scan if none exists) and Tromba's existing `cli/src/Tromba.Core/Render/` renderers — no duplicate scan network calls.
   * Writes only to a validated path inside the workspace or an explicit temp directory requested by the IDE (rejects path traversal and symlinks outside the allowed root).
   * Returns `{ outputPath, format, generatedAtUtc, summary: { critical, high, medium, low, kev, deniedLicenses, reviewLicenses, aiFindings } }`.
   * Never uploads to the Portal and never mutates `.tromba/baseline.json` unless a separate explicit baseline command is added later.

### 3.3 VS Code Extension (`IDE-03`) & JetBrains Rider Plugin (`IDE-04`)

1. **Thin-shell parity:** Both plugins delegate all scanning, policy merging, hover formatting, fix planning, AI orchestration, and report rendering to `tromba lsp`. No advisory, SPDX, or manifest parsing in TypeScript or Kotlin.
2. **Binary acquisition & verification:**
   * Resolve `tromba` in order: explicit plugin setting (`tromba.cliPath`) → `tromba` on `PATH` → managed download in plugin global storage.
   * Managed downloads fetch the pinned release archive from `mpsoares/tromba` GitHub Releases by default (with a configurable `tromba.cliReleaseRepo` override for pre-upstream `mpsoares/trombudo` testing, per `IDE-REPOS`) and MUST verify its SHA-256 against `SHA256SUMS` before execution.
   * v1 targets Windows (`win-x64`, `win-arm64`) and Linux (`linux-x64`, `linux-arm64`) using existing `cli-release.yml` assets; unsupported platforms display a clear message with manual `cliPath` instructions.
3. **Credential hygiene:**
   * Portal PAT (`tromba_pat_*`) and optional direct AI API key are stored exclusively in OS-backed IDE secure storage (**VS Code `SecretStorage`**, **Rider `PasswordSafe`**).
   * Never write tokens to `settings.json`, `.vscode/`, `.idea/`, workspace files, or output logs.
   * Pass secrets to the `tromba lsp` child process only via process environment variables (`TROMBA_USER_TOKEN`, `TROMBA_AI_API_KEY`), never via command-line arguments.
4. **Workspace configuration:**
   * Read repository defaults from `.tromba/config.yaml` automatically (via `tromba lsp`), with non-secret IDE settings for `portalUrl`, `portalProject`, `aiProvider` (`portal` | `direct` | `off`), `aiEndpoint`, `aiModel`, `maxUpgrade`, `enrich` (`kev`, `epss`), `health`, and `scanOnSave`.
5. **Diff approval UX:**
   * Deterministic manifest Quick Fixes apply directly via standard LSP `WorkspaceEdit` (undoable via Ctrl+Z / Cmd+Z).
   * AI Fix proposals MUST open in the IDE's native side-by-side Diff Viewer (VS Code `vscode.diff`, Rider `DiffManager`) with explicit **Approve & Verify** / **Approve Patch Only (disabled if policy requires verify)** / **Cancel** actions, showing provider destination, model, and remaining monthly token budget.
6. **Reporting UX:**
   * Command *"Tromba: Generate Report"* prompts for format (default: `interactive-html` or `action-md`).
   * `interactive-html` / `html` / `suppressions-html` opens in a sandboxed IDE preview (VS Code Webview with strict CSP or external browser toggle; Rider JCEF/browser) with a one-click *"Save Copy…"* action.
   * `markdown`, `action-md`, `sarif`, `cyclonedx-json`, `json`, and `csv` open directly as editor tabs (or save to user-chosen location).

## 4. Data Model

None. No new tables, columns, or migrations are required. Existing `user_personal_tokens`, `license_policies`, `package_decisions`, `suppressions`, and `ai_fix_usage_logs` tables are reused without schema changes.

## 5. Endpoints

No new Portal HTTP endpoints. Two existing endpoints widen their read-only authorization in `IDE-01`:

* `GET /api/v1/policy?project=<slug>` (`AuthPolicies.RequirePolicyRead`): now accepts valid `UserPat` (`Authorization: Bearer tromba_pat_*`) in addition to `ApiKey`, `Session`, `Bearer` (JWT), and `DevAuth`. Preserves `ETag` / `304 Not Modified`, `401` on invalid/expired/revoked PAT or pending password change, `404` on unknown project slug.
* `POST /api/v1/policy/packages?project=<slug>` (`AuthPolicies.RequirePolicyRead`): same `UserPat` admission, read-only, preserves existing `200`, `400`, `401`, `403`, `404` behavior.

Custom LSP protocol extensions (local stdio only, between IDE plugin and `tromba lsp`):

* Notification `tromba/workspaceState`: `{ scanning: bool, lastScanUtc?: string, portalConnected: bool, portalMode: "pat" | "apikey" | "offline", policySource: "portal" | "cache" | "local", staleInventories: string[], counts: { critical, high, medium, low, kev, deniedLicenses, reviewLicenses, aiFindings } }`.
* Request `tromba/getStatus`: returns current `workspaceState` plus AI Fix budget summary (if Portal PAT configured) and `tromba` CLI version.
* Commands (`workspace/executeCommand`): `tromba.rescan`, `tromba.aiCheckLocalDiff`, `tromba.aiProposeFix`, `tromba.aiApplyApprovedFix`, `tromba.clearAiDiagnostics`, `tromba.generateReport`, `tromba.openPortalUrl`.

## 6. Background Jobs

None.

## 7. UI

No Portal web frontend (`frontend/`) changes required — developers already create and revoke `tromba_pat_*` tokens in `/account` (`AUTH-04`).

IDE UI surfaces (VS Code in `IDE-03`, Rider in `IDE-04`):

* **Editor surface:** inline squiggles on manifests/lockfiles (and source files after explicit AI diff check), hover cards with `why` paths & policy reasons, lightbulb / `Alt+Enter` quick fixes.
* **Sidebar / Tool Window ("Tromba Security"):**
  * **Findings view:** grouped by manifest or severity, filterable by Vulnerability / License / Health / AI Diff, clicking jumps to exact file + line + column.
  * **Summary & Status panel:** Portal connection state, policy source (`Portal` / `Cached` / `Local`), stale-restore warning banner, AI Fix monthly token remaining bar (from `GET /api/v1/ai-fix/budget`), and quick buttons for *Rescan*, *Check Local Diff (AI)*, and *Generate Report*.
* **Status bar item:** compact badge (e.g., `Tromba: 2 Critical · 1 Denied` or `Tromba: Clean` / `Tromba: Scanning…`) opening the Findings view on click.

## 8. Audit, Security & Observability

* **Portal auth boundary:** `UserPat` read-only policy access reuses `UserPatAuthenticationHandler` (`LastUsedAtUtc` throttled to once per minute, immediate revocation on disablement or password reset). No new audit log actions are needed for read-only policy fetches; existing AI Fix usage logging (`ai_fix_usage_logs`) remains unchanged.
* **Zero code retention:** On-demand AI diff checks routed through Portal use `POST /api/v1/ai-fix/propose`, which persists metadata only and never stores source code, diffs, prompts, or patches.
* **No secret leakage:** `TROMBA_USER_TOKEN` and `TROMBA_AI_API_KEY` are never written to IDE logs, LSP `window/logMessage`, generated reports, or child build/test environments.
* **Process safety:** `tromba lsp` never executes arbitrary shell commands from scan/advisory data, never auto-runs package managers, and enforces `AiFixPatchGuard` path/size/extension bounds on all AI patches.

## 9. Docs to Update

Per `plan/WORKFLOW.md` section 3:
* `IDE-01`: add `contracts/YYYY-MM-DD-ide-policy-pat.md`; update `docs/local-auth.md` (document PAT read-only policy access) and `plan/ARCHITECTURE.md` (§4 User Personal Access Tokens).
* `IDE-02`: add `cli/docs/lsp.md` (protocol reference, editor integration notes) and update `cli/README.md`.
* `IDE-03` & `IDE-04`: add `docs/ide-integration.md` (install, PAT sign-in, VS Code & Rider setup, AI diff checks, reporting, offline behavior) and index it in `docs/README.md`.

## 10. Acceptance Criteria

1. **`IDE-01` Auth & policy tests (`UserPatTests` / `PolicySyncTests`):**
   * A valid `UserPat` for `Dev`, `LicenseAuditor`, `AppSecAuditor`, `Auditor`, or `Admin` receives `200`/`304` on `GET /api/v1/policy` and `200` on `POST /api/v1/policy/packages`.
   * Revoked, expired, disabled-account, or `MustChangePassword` PATs receive `401`/`403`.
   * The same `UserPat` continues to receive `403` on `POST /api/v1/scans`, `POST /api/v1/policy/sync`, suppression approval/request endpoints, and admin/token-management endpoints.
   * CLI `PortalClient` / `PortalPackageCheck` unit tests verify `TROMBA_USER_TOKEN` authenticates policy reads when `TROMBA_API_KEY` is absent and is never sent to scan upload.
2. **`IDE-02` LSP & column-span tests (`ManifestLocatorTests`, `LspServerTests`):**
   * `ManifestLocator` returns accurate 0-based `StartColumn`/`EndColumn` for `.csproj`, `Directory.Packages.props`, `packages.config`, and `package.json`.
   * `tromba lsp` stdio integration test completes `initialize` → `publishDiagnostics` (vulnerabilities + license policy) → `textDocument/hover` (CVE + EPSS/KEV + license + `why` path) → `textDocument/codeAction` (deterministic `WorkspaceEdit` upgrading a vulnerable dependency) → `shutdown`/`exit`.
   * Debounced file-watch updates cancel superseded scans and report `staleInventories` when a manifest is newer than `obj/project.assets.json` without spawning `dotnet restore`.
   * `tromba.aiCheckLocalDiff` executes only when explicitly invoked, publishes `tromba-ai` diagnostics on changed lines, and never writes files.
   * `tromba.aiProposeFix` returns a diff preview without touching disk; `tromba.aiApplyApprovedFix` verifies and rolls back on build/test failure.
   * `tromba.generateReport` emits valid `interactive-html`, `sarif`, `markdown`, and `cyclonedx-json` reports from the in-memory scan snapshot and rejects path traversal outside the workspace/temp target.
   * NativeAOT publish (`dotnet publish -c Release`) of `Tromba.Cli` succeeds with zero trim/AOT warnings from the LSP implementation.
3. **`IDE-03` VS Code extension:**
   * Automated extension tests verify binary resolution + SHA-256 verification, `SecretStorage` PAT handling (never in settings/logs), diagnostic display, deterministic Quick Fix edit application, AI diff preview gate, and `interactive-html` / `sarif` report generation.
   * Packages cleanly as a `.vsix` (`vsce package`).
4. **`IDE-04` JetBrains Rider plugin:**
   * Gradle build and IntelliJ Platform verifier pass against the target Rider SDK range.
   * Connects to `tromba lsp` over Rider's LSP API, displays squiggles/hover/quick-fixes, stores PAT in `PasswordSafe`, opens AI diffs in `DiffManager`, and generates/opens reports.

## 11. Out of Scope / Follow-ups

* macOS NativeAOT CLI release assets (`osx-arm64`, `osx-x64` in `.github/workflows/cli-release.yml`) and managed macOS binary download in the IDE plugins.
* Real-time as-you-type SAST / local code security rules (e.g., Roslyn/ESLint or managed Trivy-on-save diagnostics).
* In-IDE suppression / license approval request submission (`POST /api/v1/policy/sync` or dedicated user-PAT suppression request flow).
* Visual Studio (Windows) extension and Neovim/Zed configuration recipes using `tromba lsp`.
* `ADV-01` ("Simulate upgrade alternatives") surfaced as an interactive CodeLens / Quick Pick inside the IDE once `ADV-01` lands.
* Marketplace publishing automation (VS Code Marketplace, Open VSX, JetBrains Marketplace).

## 12. As Built

* **`IDE-01` (built):** `AuthPolicies.RequirePolicyRead` (`GET /api/v1/policy` and `POST /api/v1/policy/packages`) now accepts valid `UserPat` (`Authorization: Bearer tromba_pat_*`) while keeping `NotUserPatRequirement` on all other user policies and `AuthSchemes.ApiKey`-only enforcement on `RequirePipeline` routes. Note: `UserPatAuthenticationHandler` rejects `MustChangePassword = true` with `401 Unauthorized` at the authentication layer (stricter than `403`). On the CLI side, `PortalContext.Resolve(..., allowUserPat: true)` accepts `TROMBA_USER_TOKEN` when `TROMBA_API_KEY` / `--api-key` is absent (`ScanPipeline`, `DoctorCommand`), sends `Authorization: Bearer <pat>` to policy reads, forces `CreateProject = false`, and skips/refuses scan upload (`POST /api/v1/scans`).
* **`IDE-02`, `IDE-03`, `IDE-04` (pending):** `tromba lsp` (`cli/`), `mpsoares/tromba-vscode`, and `mpsoares/tromba-rider` are not yet built.
