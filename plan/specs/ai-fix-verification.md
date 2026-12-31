# AI Fix verification and rollback (`AI-16`)

Status: built
Scope: `[cli]` `[docs]`
Depends on: AI-15 ([AI-assisted fix](ai-assisted-fix.md))
Locks: none
Contract impact: none

**Baseline (2026-12-31)** — `main` at `bf62efd`.

## Objective and scope

Make CLI and TUI verification reliable across retries. Limit changes to `cli/src/Tromba.Core/Fix/`, affected CLI/TUI reporting, tests, [AI Fix docs](../../docs/ai-fix.md) and [fix help](../../cli/docs/fix.md). Preserve non-AI behaviour, read-only preview and the separate checkpoints for upgrades and security.

## Rules and acceptance tests

1. **Empty retry (AI15-R01).** In `AiFixOrchestrator`, an empty proposal after failed verification must fail the phase, exit 1 and restore its changes. An initial local scan with no findings is a valid no-op. Report a requested repair with no patch as unresolved. Test all three cases in `AiFixSecurityTests`.
2. **Approval (AI15-R02).** Compare disk contents with the original bytes used to prepare the diff before writing. If a file changed while approval was pending, abort and preserve the external edit. In `AiFixUpgradeRepairTests`, edit a file inside the approval callback and verify the external change survives.
3. **Rollback (AI15-R03).** Start the existing rollback protection before the first manifest write. Cover partial writes, step discovery, tool failures and cancellation. Simulate a failed second write and check byte-for-byte restoration, including lockfiles. Report any paths that could not be restored.
4. **Build and tests (AI15-R04).** Require a successful build for each affected project. Build detected .NET test projects before running tests with `--no-build`. Report skipped optional tests and fail if required tests are missing. Test missing build support, stale test output and incomplete security re-scans. None may produce a false verified result.
5. **Re-scan (AI15-R05).** Share the existing `FixExecutor` upgrade checks with AI upgrades. For both AI phases require complete assessment and compare all active dependency findings with the phase baseline. Test an unassessed target and a new advisory on a different transitive package. Both must fail and roll back. A failed security phase must preserve a verified upgrade. Run existing `FixTests` as a regression check.

## As Built

CLI and TUI use the same phase rollback and re-scan checks. An empty retry leaves a failed repair unresolved. Each write checks the bytes used for approval. Verification builds affected projects and .NET test projects, tracks restore outputs and compares all active findings against the phase baseline. The verified upgrade scan supplies the baseline for security in `all` mode.
