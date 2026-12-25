# Only the portal's approvals pass the CLI gate

* **Change (portal):** `localSuppressions` of a scan of any branch become pending requests. Before, only protected branches did. An old scan of a protected branch still creates none.
* **Change (CLI):** no change to any request or response shape. With a policy from `GET /api/v1/policy`, fresh or cached, the CLI gates on every vulnerability that no suppression in it covers. Rules in `.tromba/suppressions.yaml` hide nothing and are sent as `localSuppressions`. `exclude_advisories` and `--exclude-advisory` are ignored with a warning.
* **Side:** both (`GOV-07`, decision `PORTAL-WINS`).
* **Effect on `POST /api/v1/scans`:** `findings[].isSuppressed` is `true` only for findings an approved suppression covers, unless the CLI got no policy. A repository rule whose author is `tromba-portal` is requested like any other.
* **Fixed with it:** an approved `Package` suppression for a scoped npm name with an ecosystem (`npm:@scope/name`) matched nothing in the CLI, neither for vulnerabilities nor for the license rules used when the package check is not available.
* **Compatibility:** not a concern, both sides ship together.
