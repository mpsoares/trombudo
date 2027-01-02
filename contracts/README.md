# Contracts

Notes on the API and payload contract between **Tromba Portal** (`backend/`, `frontend/`) and the **Tromba CLI** (`cli/`). Rules: `plan/WORKFLOW.md`, section 7.

The contract is the table below. It is the only list of contract surfaces: `AGENTS.md`, `plan/WORKFLOW.md` and the `portal-contract` lock refer to it. A new CLI-facing endpoint (for example the planned `GET /api/v1/projects/{slug}/reachability-targets`) is added here in the PR that builds it.

| Surface | Portal side | CLI side |
| :--- | :--- | :--- |
| `POST /api/v1/scans` | `backend/src/Modules/Ingestion/Contracts/IngestionContracts.cs` | `cli/src/Tromba.Core/Portal/PortalClient.cs` |
| `GET /api/v1/policy` | `backend/src/Modules/Governance/Endpoints/PolicySyncEndpoints.cs`, `.../Contracts/GovernanceContracts.cs` | `cli/src/Tromba.Core/Portal/PortalClient.cs` |
| `POST /api/v1/policy/packages` | `backend/src/Modules/Governance/Endpoints/PackagePermissionEndpoint.cs`, `.../Contracts/PackageApprovalContracts.cs` | `cli/src/Tromba.Core/Portal/PortalPackageCheck.cs` |
| `POST /api/v1/policy/sync` | `backend/src/Modules/Governance/Endpoints/RepositorySyncEndpoint.cs`, `.../Contracts/RepositorySyncContracts.cs` | `cli/src/Tromba.Core/Portal/PortalSync.cs` |
| `POST /api/v1/projects/{slug}/reachability` | `backend/src/Modules/Ingestion/Endpoints/ReachabilityUploadEndpoints.cs` | `cli/src/Tromba.Core/Portal/PortalClient.cs` |
| `POST /api/v1/sbom-imports` | `backend/src/Modules/Ingestion/Endpoints/SbomImportEndpoints.cs` | `cli/src/Tromba.Core/Portal/PortalSbomPush.cs` |
| `GET /api/v1/projects/{slug}/exports/sbom`, `.../exports/vex` | `backend/src/Modules/Ingestion/Endpoints/VexAndPipelineExportEndpoints.cs` | — (pipelines call it with `curl`) |
| `GET /api/v1/projects/{slug}/pr-reviews/config` | `backend/src/Modules/Scanning/AiReview/ReviewEndpoints.cs`, `Contracts.cs` | `cli/src/Tromba.Core/Portal/PortalReview.cs` |
| `POST /api/v1/projects/{slug}/pr-reviews` | `backend/src/Modules/Scanning/AiReview/ReviewEndpoints.cs`, `Contracts.cs` | `cli/src/Tromba.Core/Portal/PortalReview.cs` |
| `GET /api/v1/ai-fix/budget` | `backend/src/Modules/Scanning/AiFix/AiFixEndpoints.cs`, `AiFixContracts.cs` | `cli/src/Tromba.Core/Fix/AiFixClient.cs` |
| `POST /api/v1/ai-fix/propose` | `backend/src/Modules/Scanning/AiFix/AiFixEndpoints.cs`, `AiFixContracts.cs` | `cli/src/Tromba.Core/Fix/AiFixClient.cs` |
| `GET /api/v1/projects/{slug}/ai-fix/findings` | `backend/src/Modules/Scanning/AiFix/AiFixEndpoints.cs`, `AiFixContracts.cs` | `cli/src/Tromba.Core/Fix/AiFixClient.cs` |
| Report and config JSON schemas | — | `cli/schemas/*.json` |

## When to add a note

Whenever you change one of those surfaces on either side. Add `contracts/YYYY-MM-DD-<slug>.md` with:

* **Change:** what fields, routes or schema rules changed.
* **Side:** Portal, CLI, or both, and the task ID.
* **Compatibility:** old CLI with new Portal, and new CLI with old Portal. Prefer optional fields and tolerant readers, and keep offline and fallback behavior working.

A note is the only record kept for the upstream `mpsoares/tromba` maintainers; no upstream pull request is required.
