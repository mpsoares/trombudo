# What a scan left out

* **Change:** `POST /api/v1/scans` gains the optional `uncheckedComponents`: repository-relative project file paths that the scan found but did not check (no lockfile, unsupported, unreadable, excluded by path, or not in the selected ecosystem). At most 50,000. The CLI now also sends the existing `packages[].excluded` and `excludedBy`, and uploads the findings of excluded advisories like any other finding.
* **Side:** both (`ING-06`).
* **Meaning:** the portal treats an unchecked component as out of coverage: it keeps its packages, links and findings, and marks findings the scan did not list as unconfirmed. A component that is also in `components[]` counts as checked. A vulnerability missing on an excluded package is held open the same way; licenses are checked for excluded packages, so a missing license finding still resolves.
* **Compatibility:** not a concern, both sides ship together. A client that sends neither field gets the previous behavior.
