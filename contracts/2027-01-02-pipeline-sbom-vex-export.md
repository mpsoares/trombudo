# SBOM and VEX export for pipelines (`SBOM-12`)

* **Change:** two new addresses for pipeline API keys. `GET /api/v1/projects/{slug}/exports/sbom?format=cyclonedx|spdx|spdx3` and `GET /api/v1/projects/{slug}/exports/vex?format=cdx-vex|openvex&sbomSerialNumber=`. They return the file, or `ProblemDetails` with `400`, `401`, `403` or `404`. `POST /api/v1/sbom-imports` also accepts SPDX 3.0 JSON-LD, such as the CLI's `spdx3-json`.
* **Side:** portal. The CLI does not call the new addresses; pipelines do with `curl`.
* **Compatibility:** nothing existing changed. An older portal answers `404` for the new addresses and refuses SPDX 3.0 files with `400`.
* **Shared rules:** the CLI (`VexMapper`) and the portal map findings to VEX in the same way. Both are tested with a copy of the same `vex-mapping.json`; change both copies together.
