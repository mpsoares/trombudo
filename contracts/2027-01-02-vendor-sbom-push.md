# Vendor SBOM push (`SBOM-13`)

* **Change:**
  * `tromba sbom push <file>` and `tromba sbom push --generate [target]` send an SBOM to `POST /api/v1/sbom-imports`. The CLI did not call this endpoint before. It sends `file`, `projectSlug`, `branch` and `commitSha`, and `productVersion` when given. From the answer it reads `projectId`, `projectSlug`, `branch`, `baselineMoved`, `counts.components`, `counts.imported` and `warnings`.
  * `POST /api/v1/sbom-imports` accepts the optional form field `productVersion` (up to 128 characters). It is stored on a third-party project when the import changes the inventory, and ignored otherwise.
  * API keys have a scope, `Full` or `VendorIngest`. A `VendorIngest` key may call only this endpoint, for its own project. Every other endpoint answers `403`, and so does this one for another project or with `createProject=true`.
* **Side:** both.
* **Compatibility:** existing keys are `Full`. An old portal ignores `productVersion`. The command reads nothing from the portal, so it needs no policy or scan endpoint.
