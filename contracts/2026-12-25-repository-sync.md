# Compare a repository's rules with the portal

* **Change:** new `POST /api/v1/policy/sync?project={slug}`. The CLI sends `branch`, `submit` and `rules[]` (the shape of `localSuppressions` in a scan upload). The portal answers with the `state` of each rule (`NotRequested`, `Pending`, `Approved`, `Rejected`) in the same order, `requested`, and the `packageDecisions` and `licenseIdentifications` in force. With `submit: true` it first requests the rules it does not know. API keys only.
* **Side:** both (`CLI-09`). The CLI side is the new command `tromba sync [--push]`, which also writes `.tromba/portal-policy.yaml`. No scan reads that file.
* **Also:** the portal no longer adds a request for `localSuppressions` of a scan when one under another ID of the same advisory waits, is approved, or was rejected and the rule has not changed.
* **Compatibility:** not a concern, both sides ship together.
