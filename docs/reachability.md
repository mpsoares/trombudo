# Reachability

The Tromba CLI can run static reachability analysis (`--reachability`). For each vulnerability it decides whether first-party code actually reaches the vulnerable code. The portal stores that verdict next to the finding and lets you filter by it, so a team can start with what is most likely to matter.

**A verdict is information only.** It never changes severity, SLA dates, overdue status, the health score, alerts, ticket rules or policy. In particular, an `unreachable` KEV finding is still a KEV finding: it stays in SLA tracking and alerts exactly as before. Static analysis can be wrong, and a known exploited vulnerability is never treated as lower risk because of it.

## What you see

| Verdict | Meaning |
| --- | --- |
| Reachable | A path from first-party code to the vulnerable code was found. |
| Package reachable | First-party code uses the package, but the vulnerable symbol could not be ruled in or out. |
| Reachability unknown | The analysis could not decide. |
| Unreachable | No path was found. Shown in neutral grey on purpose, never green. |
| *(no badge)* | **Not analysed.** The latest scan carried no verdict. This is different from unknown. |

- **Project Findings** and the **Findings Triage Inbox** show the verdict as a badge and have a **reachability filter**: each verdict, **Not analysed**, and **Hide unreachable** (everything except unreachable, including findings that were never analysed).
- The **finding details drawer** shows the verdict, how precisely it was reached (down to the vulnerable symbol, or only that the package is used), the vulnerable symbols considered, and the **call chain and evidence** the CLI recorded.
- The triage presets (**KEV & Unpatched**, **Overdue SLA** and the rest) clear the reachability filter, so a preset never hides a finding that a leftover filter would. Choose a reachability filter after the preset if you want both.
- The triage CSV export has a `Reachability` column. Findings with no verdict export as `NotAnalysed`.

Until the CLI sends verdicts (CLI-02), every finding is "not analysed" and the screens look as before.

## How verdicts are stored

- One verdict per finding. The CLI also records a verdict per location (for example per project in a monorepo). The portal keeps the rollup the CLI computes per finding, where **reachable beats package-reachable, which beats unknown, which beats unreachable**. Per-location verdicts are not stored.
- Each scan of the **default branch** replaces the verdict. Scans of other branches never change it, like the rest of a finding.
- **A default-branch scan without a verdict clears it.** A verdict from an older commit must not keep showing as current after the code changed, so the finding goes back to "not analysed" until a scan with `--reachability` runs again.
- If one upload lists the same finding twice, the verdicts are combined with the same ranking. A copy with no verdict counts as unknown, so combining can never make a finding look safer.
- `evidence` and `symbols` are free text from the CLI. They are bounded rather than rejected, so a verbose analysis can never fail a scan upload: at most 10 evidence lines of 500 characters, 25 symbols of 200 characters, and a reason of 500 characters. Longer text is cut with an ellipsis, and duplicates are dropped.

## API

Scan upload, `POST /api/v1/scans`. Each finding takes an optional `reachability` object that matches the CLI report schema 1.4.0, so the CLI maps its `reachability` field across unchanged:

```json
{
  "ecosystem": "npm",
  "packageName": "lodash",
  "packageVersion": "4.17.20",
  "type": "Vulnerability",
  "externalId": "CVE-2021-23337",
  "severity": "High",
  "reachability": {
    "status": "reachable",
    "level": "symbol",
    "symbols": ["template"],
    "evidence": ["src/render.ts:18 render() -> lodash template()"],
    "reason": null
  }
}
```

- `status` is required when `reachability` is present: `reachable`, `package-reachable`, `unreachable` or `unknown`. `PackageReachable` style names are accepted too. Anything else is a 400 naming `Findings[n].Reachability.Status`.
- `level` is optional: `symbol` or `package`. Anything else is a 400.
- `evidence` is the human-readable call chain the CLI reports. It is what the TODO calls `CallChain`.
- Leaving the object out is valid, and means "not analysed".

Reading:

| Request | Result |
| --- | --- |
| `GET /api/v1/projects/{id}/findings?reachability=` | Filters one project's findings |
| `GET /api/v1/findings?reachability=` | Filters the triage inbox |
| `GET /api/v1/projects/{id}/scans/{scanId}/diff` | Introduced findings carry the same verdict |

`reachability` is a comma-separated list of `reachable`, `package-reachable`, `unknown`, `unreachable` and `not-analysed`. Any other value is a 400, never a silent "show everything". Both endpoints return a `reachability` object on each finding (`status`, `level`, `symbols`, `evidence`, `reason`), or `null` when not analysed. Everyone who can read findings can read verdicts, and nothing about permissions changed.

## What the CLI still has to do (CLI-02)

`tromba` already computes everything above. Its portal client (`PortalScanFinding`) does not send it yet. CLI-02 needs to add a `reachability` object to each uploaded finding, built from the report's finding-level `reachability`, and only when the scan ran with `--reachability`. No portal change is needed for that.

## Operations

Migration `AddFindingReachability` adds five nullable columns to `findings`. It changes no existing row, so every existing finding is "not analysed". There is no new setting.
