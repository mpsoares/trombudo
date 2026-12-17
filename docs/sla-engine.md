# SLA policies and calculation

## Configure deadlines

Open **Governance → SLA Policies** (`/settings/sla`). Developers can view rules. Auditors and admins can edit one scope at a time. Each changed condition creates an audit entry in the same transaction. The new `sla_policies` table is created and seeded once by `AddSlaPolicies`. No new environment variables are needed.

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

## Live coverage

The dashboard, global triage, project findings, scan diff, compliance exports and executive digest evaluate current policies on read using `FirstSeenAt`. A policy edit applies on the next read without a worker. The overdue filter streams matching open clock inputs before paging. This adds work on large inventories.

Suppressed findings are excluded from overdue counts. The live view cannot yet reconstruct elapsed pause intervals, earlier escalation deadlines or historical rules. Resolved findings have no live clock. Existing dashboard MTTR remains an estimate. Historical analytics and breach alerts still need persisted episode events.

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
| Severity increase or KEV added | `clock.Escalate(at, newRule)` | Starts the new window at escalation. Preserves an earlier warning and deadline as caps. |
| Policy edit or changed reachability | `clock.Recalculate(at, newRule)` | Re-evaluates active time since the current start, preserving escalation caps. |
| Approved suppression becomes effective | `clock.Pause(at)` | Stops elapsed SLA time while retaining the original due date for the calculation. |
| Last applicable suppression ends | `clock.Resume(at)` | Moves warning and deadline by time paused, including any escalation caps. |
| Fixed | `clock.Resolve(resolvedAt)` | Freezes the classification and records the actual resolution timestamp. |

For multiple matching approvals use the union of their valid intervals. Pause only while at least one approved suppression applies. Resume at expiry or revocation, even if a background job observes the change later. Pending and rejected requests do not start a pause. A fix during a pause receives credit only up to the fix time. A reopened issue starts another episode.

`StatusAt(asOf)` treats the warning threshold as inclusive and the deadline as inclusive for compliance. With a 48-hour rule at 80%, the warning begins at 38h24m. At exactly 48 hours a fix is within SLA. Any later fix is late. A paused episode never contributes to breached or at-risk counts. Use a snapshot from the period being measured. A clock cannot answer queries before its latest event.

## Measure outcomes

Pass one `SlaIssue` per episode to `SlaMetrics.Calculate(snapshot, from, asOf)`. The time bounds are inclusive. Open counts are a snapshot at period end. Closed counts include resolutions within the window, including issues opened before it unless `newOnly` is enabled. Project and severity/KEV filters compose. A KEV finding matching both selected criteria counts once.

MTTR is elapsed wall-clock hours from the original first sighting to actual resolution. Escalations, approved pauses and absent deadlines do not remove time from MTTR. No resolutions yields null. The engine never substitutes the last observation for the resolution date.

## Remaining integration work

1. Persist the timestamped episode transitions or equivalent state. First seen and due date alone cannot reconstruct pauses, escalation caps or historical status. For older data with no known resolution time, flag incomplete MTTR coverage.
2. Feed actual scan, KEV, suppression and policy changes into the engine. Supply the approved interval union and give policy updates the same validation as the initial snapshot.
3. Use the same snapshots for the dashboard, findings, SLA endpoints and drill-downs. For daily points, supply the historical snapshot for each day. Avoid projecting today's state backwards.
4. Connect notifications to the existing outbox with daily per-finding and event-type deduplication. No notifications are sent by this library.

Run the calculation tests from `backend` with `dotnet test tests/TrombaPortal.UnitTests --filter FullyQualifiedName~Sla`.
