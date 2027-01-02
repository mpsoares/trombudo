# SBOM and VEX report formats (`SBOM-11`, CLI)

* **Change:** `cli/schemas/report.v1.schema.json`: the format enum of `effectiveOptions` also allows `spdx-json`, `spdx3-json`, `cdx-vex` and `openvex`. No field was added or removed. Uploaded reports are unchanged.
* **Side:** CLI.
* **Compatibility:** the portal does not check the format name, so an old portal accepts the reports.
