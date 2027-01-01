# Security Debt & Remediation Optimizer (`OPT-01`)
Status: planned
Scope: `[backend]` `[frontend]` `[docs]`
Depends on: none
Locks: `openapi-client`, `route:/campaigns`
Contract impact: none

**Baseline (2027-01-01, main at 95c6fb5):** `backend/src/TrombaPortal.Infrastructure/Entities/InventoryEntities.cs` stores findings, aliases, fixed-version hints, KEV and reachability. `backend/src/Modules/Ingestion/Services/UpgradeCampaignProgress.cs` measures live campaign progress. [Upgrade campaigns](../../docs/upgrade-campaigns.md) already group versions and track targets. Newest in use is neither a verified fix nor a registry recommendation.

## 1. Objective

Answer “Which five package upgrades should we investigate first across this portfolio?” Show the additional exposure each action could address, who owns it and what remains uncertain. Keep a clear distinction between estimated impact and completed campaign work.

## 2. Scope

* Allowed: Ingestion read models and endpoints beside campaign progress, backend tests, generated OpenAPI client, campaigns feature and docs.
* Deliver the read-only ranking and breakdown first, then the campaign handoff using the existing creation form.
* Forbidden: new cross-module joins, external registry calls, executing builds, auto-creating campaigns or tickets, changing findings, suppressions, SLA clocks, health scores or campaign completion rules. No CLI changes.

## 3. Rules

### 3.1 Establish the denominator

* Use one consistent read of active projects and their current protected baseline inventories. Apply existing project visibility, group, team, tier and ecosystem filters before aggregation. Keep unassigned teams visible. Never include historical scans or archived projects.
* Count open vulnerability findings only. Exclude resolved, suppressed and license records. Show non-production-only findings separately using existing component classifications. Mixed production and non-production counts once. Unknown production scope remains visible and labelled.
* A unit of exposure is one project, ecosystem, normalized package name, installed version and advisory identity. Merge overlapping external IDs and aliases transitively within that scope. Collapse paths and components, retain all evidence links and use the highest severity and any KEV flag. Different projects and coexisting installed versions count separately. Also report distinct projects and advisory identities separately from exposure counts.
* Put findings marked `IsUnconfirmed`, missing inventories, unsupported ecosystems, ambiguous version mappings and absent fix hints in an investigation breakdown. Never infer zero risk from missing data. Count projects with no inventory separately from known exposures. Use one primary reason per excluded exposure in the order above.

### 3.2 Build actions

* Candidate key is ecosystem, normalized package and exact target version. For NuGet and npm use existing ecosystem comparators. Generate candidates from observed stable `FixedVersion` values only. Exclude invalid versions, downgrades and prerelease inputs from automatic planning. Show them for investigation.
* An action can claim an exposure only for a strictly newer target matching its exact normalized fix hint. Never extrapolate a fix to a higher version from a lower hint alone. Conflicting alias hints require investigation. This conservative first version can undercount benefits. No inferred transitive parent, registry availability, feed approval or build compatibility.
* Show direct, transitive-only and unknown relationship counts. Direct wins for mixed paths but flag remaining transitive paths for validation. Display effort indicators as project count, teams, major-version transitions and transitive-only projects. Do not invent engineering hours or a number of PRs.
* Link the active campaign for the same package if present. Show whether targets match. Campaign membership or an existing ticket does not remove exposure. Never suggest a duplicate active campaign.

### 3.3 Rank additional impact

1. Start with an empty covered set. For each candidate take the set difference between its eligible exposures and those already covered.
2. Compare these additional sets lexicographically by descending KEV count, critical count, high count, Tier 1 count, confirmed symbol-reachable count and total count. Use current revision evidence only. Unknown reachability contributes to total and never means unreachable. These dimensions overlap and must never be summed.
3. Break ties by fewer projects requiring a major change, fewer transitive-only projects, then ecosystem and normalized name in ordinal order and ascending ecosystem version. Return the winning reason and raw counts. This is a deterministic greedy shortlist, with no global optimality claim.
4. Add the winner's additional set to covered. Remove other targets for that package from this plan to avoid contradictory campaigns. Show the omitted alternatives in the breakdown. Their uncovered exposures remain eligible but unselected. Repeat until the limit or no positive gain. Compute remaining debt as total in-scope exposures minus the covered union, including unresolved investigation items. Separate eligible but unselected items from those without a usable action.
5. Example: A targets two KEV exposures across two projects, B targets nine high exposures without KEV, C is another target for A with one high exposure. A then B wins for limit two. Of twelve distinct exposures, eleven are potentially addressed and one remains. Repeating A through three dependency paths does not change the result.

## 4. Data model

No migration. `RemediationPlanDto` contains `asOfUtc`, `totalExposures`, `estimatedCovered`, `remaining`, `investigationCounts`, `projectsWithoutInventory` and ordered `actions`. Each `RemediationActionDto` contains rank, ecosystem, packageName, targetVersion, additionalExposures, projectCount, teamCount, priority counts, effort indicators, reason and nullable activeCampaignId. Compute aggregates server-side with bounded projections and no query per project.

## 5. Endpoints

* `GET /api/v1/remediation-plan` (`RequireDev`): optional `team`, `tier`, `groupId`, `ecosystem` with campaign filter semantics, plus `limit` default 5, range 1–20. Return 200 with the full bounded shortlist, including empty results.
* `GET /api/v1/remediation-plan/details` (`RequireDev`): same filters, plus either an action tuple (`actionEcosystem`, `packageName`, `targetVersion`) or `investigationReason`. Return 200 with `RemediationDetailPageDto` containing timestamp, total, alternative targets and rows of project, team, installed version, advisory, finding IDs, evidence and reason. Sort by project slug, version, advisory then finding ID. Page from 1, default size 25, maximum 100. Recompute on read. Return 404 for a vanished or invisible action and offer refresh.
* Both reads are idempotent. Return 400 ProblemDetails for malformed filters or paging, standard 401/403 for auth failures. Regenerate TypeScript types from OpenAPI. These are browser endpoints only.

## 6. Background jobs

None. Recompute on request. Honour request cancellation and report query duration and result counts.

## 7. UI

Add a **Remediation plan** tab to `/campaigns` for campaign readers. Default to five actions. Show inventory gaps, baseline timestamp where available, projected coverage, remaining debt and a “Why this rank?” breakdown. Every result says “Estimated from advisory fix versions”. Link to project findings and show how to validate locally with the [Advisor](intelligent-upgrade-advisor.md) once available.

Preserve filters on drill-down. Distinguish loading, retryable errors, no matching projects, no open exposure and no actionable fixes. Show stale results on refresh failure with their timestamp. Campaign managers may prefill the existing form only after explicit selection. Warn that campaign scope can extend beyond the filtered preview and show the actual scope before confirmation. Existing conflicts refresh the active campaign link.

## 8. Audit, security and observability

No new audit actions. Existing `RequireAppSecAuditor` and `UpgradeCampaign.Created` remain authoritative for creation. Apply visibility to details, alternatives and totals equally. Log duration and aggregate counts only. No package names, customer data or advisory evidence in telemetry.

## 9. Docs to update

Extend `docs/upgrade-campaigns.md` with the ranking order, worked example, limitations and handoff. Document read-model ownership in `plan/ARCHITECTURE.md` if boundaries change.

## 10. Acceptance criteria

1. `RemediationPlanTests` reproduces the twelve-exposure example under shuffled input. Alias chains and mixed paths collapse, two installed versions remain distinct, and coverage plus remaining equals total.
2. The same suite verifies missing and conflicting hints, unknown reachability, differing fix versions, major transitions, unsupported ecosystems and incomplete assessments. None creates a false resolution.
3. `RemediationPlanEndpointTests` verifies role boundaries, scoped counts, pagination, stale action 404, invalid limit 400 and zero persisted mutations. Query count stays bounded as project count increases.
4. `RemediationPlanTab.test.tsx` verifies all empty states, ranking explanation, filter preservation, scope warning, read-only roles, existing campaign links and creation conflict handling.
5. Regenerate the API client, run backend build and affected tests against disposable PostgreSQL, then frontend typecheck, tests and build.

## 11. Follow-ups

Verified comparisons uploaded by CI would need a separate contract and provenance design. Shared parent upgrades, base images, effort calibration and historical trends are separate extensions.

## 12. As Built

Pending implementation.
