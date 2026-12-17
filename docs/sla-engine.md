# SLA calculation core

The code in `backend/src/TrombaPortal.Infrastructure/Governance/Sla*.cs` is a shared, in-memory calculation library. It has no database, HTTP or background worker dependencies. The existing dashboard and alerts still use their current rules until the portal adopts these calculations.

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

## Integration checklist

1. Persist policy rules, including the optional longer unreachable window. Keep the current portal behavior until an explicit rollout. Seed tier rules once. Validate the full effective snapshot before saving.
2. Persist the timestamped episode transitions or equivalent state. First seen and due date alone cannot reconstruct pauses, escalation caps or historical status. For older data with no known resolution time, flag incomplete MTTR coverage.
3. Feed actual scan, KEV, suppression and policy changes into the engine. Supply the approved interval union and give policy updates the same validation as the initial snapshot.
4. Use the same snapshots for the dashboard, findings, SLA endpoints and drill-downs. For daily points, supply the historical snapshot for each day. Avoid projecting today's state backwards.
5. Connect notifications to the existing outbox with daily per-finding and event-type deduplication. No notifications are sent by this library.

Run the calculation tests from `backend` with `dotnet test tests/TrombaPortal.UnitTests --filter FullyQualifiedName~Sla`.
