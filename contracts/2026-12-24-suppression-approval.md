# Only the portal suppresses its findings

* **Change:** the portal no longer takes a finding's status from `findings[].isSuppressed` of `POST /api/v1/scans`. It applies its own approved, unexpired suppressions to each finding the scan lists. A suppressed finding the scan did not list opens when no approval covers it any more. The portal keeps the `aliases` of the latest scan that listed the finding for this. The field stays and says only what the scan did locally.
* **New field:** the optional `findings[].aliases`, the advisory's other IDs (at most 50, each up to 200 characters), so that an approval written for any of them applies. When two advisories share one `externalId`, only the aliases both have are sent.
* **Side:** both (`GOV-05`).
* **CLI:** findings suppressed in the repository are uploaded with KEV, EPSS and reachability, because they stay open until approved. `localSuppressions[].targetValue` names the ID the finding is uploaded under, when the rule used another ID of the same advisory. A rule for an advisory that matches no finding in the scan is not sent.
* **Compatibility:** not a concern, both sides ship together. Without `aliases` an approval applies by `externalId` and package only.
