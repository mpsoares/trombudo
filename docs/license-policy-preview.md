# Preview a license policy

Open **License Policies** as an Auditor or Admin. Select a different decision, choose the delete icon, or fill out **Add License Policy** and select **Preview impact**. Expand a project to see affected versions and whether each dependency is direct or transitive. Enter a **Reason** (3 to 1,000 characters) explaining why the policy is being added, changed, or removed — the confirmation button stays disabled until a valid reason is provided. Cancel or go back to revise the proposal. Only the final confirmation writes the change and records the reason on the policy (for create/update) and in `AuditLogs` (including deletions).

## Reading the result

- **Effective rule** compares the current decision with the proposed one. Removing a project policy restores the global rule when present. A new override matching its inherited decision can have zero immediate impact.
- **Package versions** counts distinct ecosystem, package and version combinations with a changed decision. Each project lists its own uses. A shared version contributes once to the total and appears in each affected project.
- **Project rules** take precedence over a global change. Approved, unexpired license and package suppressions are counted separately after applying project precedence.
- **Coverage** uses current active-project inventory and case-insensitive, trimmed license IDs. Related expressions are shown separately when detected. For example, a denial of MIT alone does not determine the result of `Apache-2.0 OR MIT`. The simulator does not evaluate SPDX expressions, local Tromba configuration or missing inventory. Use a fresh CLI scan to confirm CI behavior.

## API

Send `POST /api/v1/license-policies/simulate` with the same Auditor or Admin authorization as policy editing. For example, to preview a new global policy for an ID that has no existing global rule, send

```json
{
  "spdxId": "ISC",
  "projectId": null,
  "decision": "ReviewRequired",
  "remove": false
}
```

For a project rule, supply its project ID. For an edit, include the existing `policyId` and the matching scope and license ID. For deletion also set `remove` to true and `decision` to null. A 409 indicates a conflicting or stale rule. Refresh the list and preview again.

The endpoint reads current data without saving a policy, writing findings, or invalidating the policy cache. The preview is a snapshot. Recheck after changes to inventory, rules or suppressions.

When confirming the change, `POST /api/v1/license-policies`, `PUT /api/v1/license-policies/{id}`, and `DELETE /api/v1/license-policies/{id}` all require a JSON body with `reason` (3 to 1,000 characters after trimming) and return `400` without it. For `DELETE`, send `{ "reason": "..." }` in the request body rather than in the URL.
