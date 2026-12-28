# SLA policies and calculation

## Configure deadlines

Open **Governance → SLA Policies** (`/settings/sla`). Everyone can view rules. AppSec Auditors, Auditors and Admins can edit one scope at a time. Each changed condition creates an audit entry in the same transaction. The new `sla_policies` table is created and seeded once by `AddSlaPolicies`. No new environment variables are needed.

| Tier | KEV | Critical | High | Medium | Low |
| --- | ---: | ---: | ---: | ---: | ---: |
| Organization | 48h | 7d | 30d | 90d | Off |
| Tier 1 | 48h | 7d | 30d | 90d | Off |
| Tier 2 | 72h | 14d | 45d | 120d | Off |
| Tier 3 and Experimental | 7d | 30d | 60d | Off | Off |

The organization starts with the original portal deadlines. Select **Inherit** for a tier condition to use the organization rule. Seeded tiers have explicit rules, including **No SLA**, so changing an organization rule only affects scopes that inherit it. All windows use elapsed hours. A warning at 80% of a 100-hour deadline starts after 80 hours.

Use `GET /api/v1/sla-policies` for the organization, `?tier=Tier2` for a tier, or `?projectId=<uuid>` for a project. Each row returns the local rule and inherited fallback. `PUT` to the same path with scope selectors in the body, the returned revision and just the changed conditions. For example, to allow 60 days for an unreachable Tier 2 High finding while retaining 45 days for other High findings, send the following body after reading that tier.

```json
{
  "projectId": null,
  "tier": "Tier2",
  "revision": "<revision from GET>",
  "rules": [{
    "condition": "High",
    "inherit": false,
    "remediationHours": 1080,
    "warningBeforePercent": 80,
    "unreachable": "Extend",
    "unreachableHours": 1440
  }]
}
```

A stale edit returns HTTP 409. Reload and compare the latest values before reapplying changes. Saving an inherited rule removes the local override. KEV always requires a positive deadline and default reachability behavior.

## SLA analytics

Open **Posture → SLA Analytics** (`/sla`). Select a UTC period, new or existing episodes, any combination of severities and KEV, and optionally a project. A finding matching both KEV and its severity counts once. Select a total to inspect its episodes, or a daily chart segment to see the records behind that point.

* Outside SLA and approaching SLA count active deadlines at the end of the selected period. A deadline is breached only after its due time.
* Fixed within SLA and fixed after SLA count resolutions during the period. Episodes without a deadline count toward MTTR but neither fixed classification. A finding that was fixed, reopened and fixed again counts twice here. The [dashboard](dashboard.md) counts only findings that are still resolved, once each.
* Findings used only by `Test` or `DevOnly` components receive SLA status `Excluded` by default (KEV included) unless the repository enables `SlaIncludesNonProduction` (`docs/monorepo-components.md`). Excluded findings never fire `SlaAlerts`, are omitted from SLA counters and MTTR, and are reported in `excludedNonProduction`. When an excluded finding becomes counted (via component reclassification to `Production` or enabling `SlaIncludesNonProduction`), a fresh SLA clock starts at `SlaCountedSince` rather than `FirstSeenAt`.
* New only uses the episode opening date. Each reopening starts a separate clock. A later policy change never rewrites an earlier fix.
* Each day shows the open counts at that day's end and the fixes on that day. Today's cutoff is the current time. History before the first checkpoint is unavailable.

`GET /api/v1/sla/metrics` requires Dev access. Example queries are `?range=90d&severity=Kev,High&issueScope=new` and `?range=custom&from=2026-12-01&to=2026-12-15&status=Breached&day=2026-12-12`. Presets cover 30, 90, 180 and 365 days. Filter by `projectId` using a UUID. The optional `status` and `day` select details, leaving the summary and chart in context. Details use 50 rows per `page`.

## Recording and upgrading

The `AddSlaCheckpoints` migration adds an append-only history linked to each finding. A checkpoint stores the applied rule, the clock including pause and escalation state, the severity and KEV flag, and any known expiration or resolution. The checkpoint and the triggering business change commit in one transaction. Reads derive the status at the requested time, so crossing a deadline or an approval expiring does not require polling. Policy edits recalculate affected active clocks in the settings transaction.

On initial rollout with `Database:AutoMigrate` enabled, the API seeds existing unresolved findings using their first-seen timestamps and current rules. Earlier transitions cannot be reconstructed. Legacy resolved findings without a confirmed resolution timestamp are excluded from MTTR. The first complete baseline scan on a protected branch that confirms absence supplies the fix timestamp. Incomplete assessments keep the episode open. A late upload cannot replace a newer protected-branch baseline. An asynchronous reachability verdict may adjust an open deadline under an explicit non-KEV policy. It never counts as a resolution, even for an older finding whose original fix time is unknown.

Only active portal approvals pause an SLA. A suppression in a repository neither hides the finding nor pauses its SLA until the portal approves it. A project or global approval can match any ID of the advisory (CVE or GHSA), the package in any [documented form](suppression-taxonomy.md#how-a-rule-is-matched) (`name`, `name@version`, `ecosystem:name`, `ecosystem:name@version`), or the license for a license finding. The clock pauses exactly when the approval may hide the finding: if a package needs two denied licenses, both must be approved, and the pause ends when the first of them does. Overlapping approvals share one pause. Revocation of the final matching approval resumes the clock immediately. Expiry resumes it at the expiration timestamp even if the worker was offline.

The dashboard, triage, finding details, compliance exports and executive digest read the same clock history. The analytics page displays current warnings and breaches directly. The `SlaAlerts` job records `SlaAtRisk` and `SlaBreached` at most once per finding, state and UTC day. The job runs independently of the outbox dispatcher. Set `BackgroundJobs:SlaAlerts:Enabled` to control it and `BackgroundJobs:SlaAlerts:IntervalMinutes` to change its five-minute default. People see them in the portal's [notifications](dashboard.md#follow-notifications), on the first day of each state. They bypass external delivery. No Teams webhook is required.

## Evaluate a finding

```csharp
var policy = new SlaPolicy(SlaPolicy.InitialRules());
var applied = policy.Resolve(project.Id, project.CriticalityTier,
    finding.Severity, finding.IsKev, finding.Reachability);
var clock = new SlaClock(finding.FirstSeenAt, applied);
var status = clock.StatusAt(asOf);
```

Build one policy per snapshot. `InitialRules()` supplies the 20 explicit tier defaults. A stored policy set can also contain organization defaults and project overrides. A rule with neither tier nor project is organization-wide. Replace a rule at the same scope before constructing the policy. Duplicate rules at one scope are an error.

Resolution selects the condition first. KEV always wins over severity, including unknown severity. Within that condition, project overrides tier, then organization. Absent rules inherit. A rule with null hours explicitly disables the deadline. KEV rejects disabled deadlines and reachability exceptions. A missing effective KEV rule raises an error so a configuration gap cannot silently grant an exemption.

Only an explicit `Unreachable` verdict can activate an alternate window. `Extend` requires `UnreachableHours` strictly greater than `RemediationHours`. It is the **total replacement window**, not additional hours. `Exclude` makes the finding inapplicable. Default behavior leaves the window unchanged. Other verdicts and missing data have no effect.

## Apply lifecycle events

Every transition returns a new clock. Keep its return value. Use actual timestamps in chronological order.

| Event | Call | Result |
| --- | --- | --- |
| New finding | `new SlaClock(firstSeenAt, applied)` | Starts a new episode. |
| Severity increase or KEV added | `clock.Escalate(at, newRule)` | Starts the new window at escalation. Preserves an earlier warning and deadline as caps. A finding that was `Unknown` therefore gets its window when its first rating arrives. An upload without a severity does not clear a known one. |
| Policy edit or changed reachability | `clock.Recalculate(at, newRule)` | Re-evaluates active time since the current start, preserving escalation caps. |
| Approved suppression becomes effective | `clock.Pause(at)` | Stops elapsed SLA time while retaining the original due date for the calculation. |
| Last applicable suppression ends | `clock.Resume(at)` | Moves warning and deadline by time paused, including any escalation caps. |
| Fixed | `clock.Resolve(resolvedAt)` | Freezes the classification and records the actual resolution timestamp. |

For multiple matching approvals use the union of their valid intervals. Pause only while at least one approved suppression applies. Resume at expiry or revocation, even if a background job observes the change later. Pending and rejected requests do not start a pause. A fix during a pause receives credit only up to the fix time. A reopened issue starts another episode.

`StatusAt(asOf)` treats the warning threshold as inclusive and the deadline as inclusive for compliance. With a 48-hour rule at 80%, the warning begins at 38h24m. At exactly 48 hours a fix is within SLA. Any later fix is late. A paused episode never contributes to breached or at-risk counts. Use a snapshot from the period being measured. A clock cannot answer queries before its latest event.

## Measure outcomes

Pass one `SlaIssue` per episode to `SlaMetrics.Calculate(snapshot, from, asOf)`. The time bounds are inclusive. Open counts are a snapshot at period end. Closed counts include resolutions within the window, including issues opened before it unless `newOnly` is enabled. Project and severity/KEV filters compose. A KEV finding matching both selected criteria counts once.

MTTR is elapsed wall-clock hours from the original first sighting to actual resolution. Escalations, approved pauses and absent deadlines do not remove time from MTTR. No resolutions yields null. The engine never substitutes the last observation for the resolution date.

## Verification

Run `dotnet test tests/TrombaPortal.UnitTests --filter FullyQualifiedName~Sla` from `backend`. Run integration tests against disposable PostgreSQL with `dotnet test tests/TrombaPortal.IntegrationTests --filter FullyQualifiedName~FindingReachabilityTests`. The lifecycle tests reuse the scan upload and triage fixtures in that class.
