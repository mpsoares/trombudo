# Intelligent Upgrade Advisor (`ADV-01`)
Status: planned
Scope: `[cli]` `[docs]`
Depends on: none
Locks: `cli-flags`
Contract impact: none

**Baseline (2027-01-01, main at 95c6fb5):** `cli/src/Tromba.Core/Fix/FixPlanner.cs` plans edits, `FixExecutor.cs` applies them and `cli/src/Tromba.Cli/FixCommand.cs` already supports `fix --verify`. `Scanning/ScanPipeline.cs` and `Feeds/FeedRemediation.cs` handle feed checks and eligible targets. The missing step is comparing alternatives before modifying the working copy.

## 1. Objective

Help a developer choose the smallest viable upgrade that removes the most known risk. Show what changed, which checks ran and why another option was rejected. A recommendation describes the tested revision only.

## 2. Scope

* Allowed: CLI argument parsing, help, a new `UpgradeCommand`, Core/Fix, existing scanning and feed services, terminal rendering, tests and CLI docs.
* First slice: deterministic preview for one direct NuGet or npm package. Second slice: opt-in isolated verification using the same candidate model. Both are required for completion.
* Forbidden: editing the original checkout, applying a fix, pushing a PR, uploading scans, changing CI gates, Portal code or shared report schemas. No AI provider or PAT required.

## 3. Rules

### 3.1 Select the input

```powershell
tromba upgrade simulate Newtonsoft.Json --ecosystem nuget --project src/App/App.csproj --max-upgrade minor --check-feeds
tromba upgrade simulate @example/ui --ecosystem npm --project web/package.json --verify --run-tests
```

* Run from the repository root. Resolve the name against the current scan. Require disambiguation by ecosystem and repository-relative manifest when multiple matches exist. Reject escaping paths. Show matching locations on ambiguity. A transitive-only dependency gets a manual result with known parent paths. Never silently add an override.
* Reuse fix planner editability, version ordering, upgrade bounds and feed settings. A shared central declaration includes every affected consumer in the comparison. If that set cannot be determined, return manual. Unsupported ranges, unresolved versions and ambiguous edits stay manual.
* Preview never invokes a package manager, restore, build or test. Use available advisory fixes and versions from explicitly configured sources. Respect offline mode, registry mapping and private scopes. Never probe a public registry as fallback for private names. Label incomplete version lists and their source.

### 3.2 Compare bounded candidates

1. Deduplicate stable versions strictly above the resolved version within the effective upgrade bound. Include prereleases only for an existing prerelease on the same release line. Reject incompatible or unparseable targets with a reason.
2. Select at most three distinct versions: the lowest known fix for any current finding, the lowest version with maximum known advisory coverage, and the highest eligible observed version. Merge labels on ties. Compare against all known affected ranges including reintroduced vulnerabilities. A fixed-version hint alone is an estimate. Missing evidence is unknown.
3. With `--check-feeds`, require positive evidence for the exact target before verification. Distinguish missing from incomplete lookup. Recheck the resolved inventory, including newly introduced transitives, after restore. A feed hit establishes availability only. Preserve existing license, suppression, health and vulnerability policy semantics (`PKG-GATE`, `PORTAL-WINS`). Mark unevaluated checks explicitly.
4. Preview displays estimates only. After verification, exclude candidates with incomplete required checks, new active vulnerabilities, policy failures, failed builds or failed requested tests. Require at least one confirmed removal. Rank remaining candidates by most KEV removals, then critical, high, total removals, fewest changed transitive identities and lowest target version. Display the deciding comparison. When none qualify, show reasons and no recommendation.

### 3.3 Verification

* `--run-tests` requires `--verify`. Require a clean, committed Git revision and a supported disposable sandbox. Export tracked files from that revision into a fresh environment for the unchanged control and each candidate. No shared writable caches, host checkout mounts, host credentials, Docker socket or inherited environment. Reject escaping links. If isolation is unavailable, stop before executing repository code.
* Use a pinned toolchain image and identical settings for all runs. Allow only configured package sources during restore through a credential-isolating proxy. Build and test offline. Disable npm lifecycle scripts during install. No arbitrary command strings from scan data. Limit each run to ten minutes, terminate the process tree on cancellation and dispose of the environment on all exits.
* Run the existing planner against the isolated copy with an exact target. Refresh lock state with the detected supported manager, restore, build, optionally run tests, and re-scan against the same advisory snapshot as the control. Initially support dotnet and npm lockfiles. Unsupported tools, missing build scripts, absent requested tests and zero executed tests are explicit incomplete checks. Stop comparisons if the control fails.
* Confirm the requested version resolved in every targeted location. Compare complete inventories by ecosystem, normalized name, consumer and dependency context. Match findings by advisory identity including aliases across versions. A vulnerability still present on another path in the same consumer is residual. A suppression change, excluded component or lost coverage cannot count as a fix. List direct and transitive additions, removals, version changes, license changes, residual and new findings separately.

## 4. Data model

In-memory `UpgradeComparison` holds revision, scope, source completeness, control and up to three `UpgradeCandidate` records. Each has target, labels, affected consumers, evidence level, deltas, check statuses and reasons. No migration or persisted results.

## 5. Endpoints

None. CLI exits 0 for a completed preview with eligible options or a verified recommendation, 1 for a conclusive manual/no viable outcome and 2 for invalid input or required evidence unavailable. A failed candidate does not hide a successful alternative. Preserve existing scan and fix exits.

## 6. Background jobs

None.

## 7. UI

Terminal comparison with current version and candidate columns. Show `Estimated`, `Verified`, `Rejected` or `Incomplete` and per-check `Pass`, `Fail`, `Unknown` or `Not run`. Print the revision, recommendation and limitations in plain text without relying on colour. No claim of API compatibility or production remediation.

## 8. Audit, security and observability

No Portal audit writes. Show durations and bounded sanitized diagnostics only. Never print tokens, environment values, authenticated URLs or raw child output. Verification executes untrusted project code. Document sandbox prerequisites before enabling it.

## 9. Docs to update

Update `cli/README.md`, CLI help and `cli/docs/azure-devops.md` with preview, verification, source restrictions, exit codes and a private-feed example. Cross-link [portfolio planning](security-debt-remediation-optimizer.md).

## 10. Acceptance criteria

1. `UpgradeAdvisorTests`: a minor cap excludes a major, duplicate labels merge, a reintroduced CVE is residual and input order cannot change ranking.
2. `UpgradeCommandTests`: scoped npm names, central NuGet consumers, ambiguous manifests, transitive-only and offline inputs give the documented outcomes with zero preview tool executions.
3. `UpgradeFeedTests`: missing exact version, unavailable feed and missing new transitive produce distinct reasons, including when there are zero CVEs. No public fallback.
4. `UpgradeVerificationTests`: failing control, incomplete scan, changed alias, residual path, failed tests and new vulnerability cannot produce false removals. A smaller verified fix beats a failing latest version.
5. Sandbox integration fixtures for both managers prove original files and Git status unchanged on success, failure, timeout and cancellation. A sentinel host secret is inaccessible. Missing isolation executes no child build.
6. Existing fix, feed and scan tests remain green. Verify Release build and affected CLI tests using the repository workflow.

## 11. Follow-ups

Automated parent selection, API compatibility analysis, pnpm/yarn verification and sharing evidence with the Portal require separate work. The Optimizer can ship independently.

## 12. As Built

Pending implementation.
