# VEX: which vulnerabilities affect you

An SBOM says what a project contains. A VEX document (Vulnerability Exploitability eXchange) says, for each known vulnerability in it, whether it affects the project. Send both to customers who scan your SBOM and ask about the results.

The portal writes two formats with the same content:

| `format` | Standard | Use it when |
| :--- | :--- | :--- |
| `cdx-vex` (default) | CycloneDX 1.6 VEX JSON | You send a CycloneDX SBOM, or are not sure |
| `openvex` | OpenVEX 0.2.0 JSON | The reader's scanner takes OpenVEX |

The [CLI](../cli/docs/output-formats.md) writes the same formats from a scan, without the portal.

## Where to get one

| For | Portal | API | Who |
| :--- | :--- | :--- | :--- |
| A project | `/reports` → **SBOM & Interop** | `GET /api/v1/reports/vex/{projectId}?format=` | every signed-in role |
| A saved snapshot | the same tab, **Saved Snapshots** | `POST /api/v1/reports/artifacts` with `reportType: "sbom"` | as for other [reports](reporting.md) |
| A release | `/compliance` → **Releases** → **Download VEX** | `GET /api/v1/releases/{id}/vex?format=` | AppSec Auditor, Auditor, Admin |
| A pipeline | — | `GET /api/v1/projects/{slug}/exports/vex?format=` | pipeline API key |

`includeResolved=true` on the project address adds vulnerabilities that are gone from the project, as `resolved` / `fixed`. Every export is in the audit log as `Report.Exported`.

## What a statement says

The first row that matches decides. Only approved suppressions that have not expired count. License findings are never included.

| The portal knows | CycloneDX `state` (`justification`) | OpenVEX `status` (`justification`) |
| :--- | :--- | :--- |
| Suppressed as false positive | `false_positive` | `not_affected` (`vulnerable_code_not_present`) |
| Suppressed as mitigated | `not_affected` (`protected_by_mitigating_control`) | `not_affected` (`inline_mitigations_already_exist`) |
| Suppressed as not exploitable | `not_affected` (`code_not_reachable`) | `not_affected` (`vulnerable_code_not_in_execute_path`) |
| Unreachable, and not known to be exploited | `not_affected` (`code_not_reachable`) | `not_affected` (`vulnerable_code_not_in_execute_path`) |
| Risk accepted | `in_triage`, response `will_not_fix` | `under_investigation` |
| Vulnerable code is reachable | `exploitable` | `affected`, with the version that fixes it |
| Anything else, such as no [reachability](reachability.md) analysis | `in_triage` | `under_investigation` |

- **Known exploited vulnerabilities** (CISA KEV) are never called "not affected" because of reachability alone. A person has to say so with a suppression. The same applies to a finding that no completed Active Scan has compared with KEV yet.
- **A release** is judged by what is known now about the packages it contained. A reachability result counts only when it is for the commit that was released.

## Before you send it

- **Read the suppression reasons.** The reason and its end date are in the document. Links, e-mail addresses, file shares, IP addresses with a port or from a private network, and server names with a path or an internal ending such as `.corp` or `.local` are replaced with `[removed]`. Other internal details are not, such as the name of a person, or `wiki.example.com` alone. Names of requesters and reviewers, review comments and the project owner's address are never included.
- **Look for gaps.** If the last scan was incomplete, the release was not checked yet, or its package list has gaps, the document says so: `tromba:vex-incomplete` in the CycloneDX `metadata.properties`, and `(incomplete: …)` in the OpenVEX `tooling`. A vulnerability without a statement is then not proven to be absent.
- **A project without vulnerabilities** gives an empty list. The official OpenVEX schema asks for at least one statement, so a strict validator rejects that file.

## Link it to the SBOM

Pass the `serialNumber` of a CycloneDX SBOM that the portal made for the same project, and every statement points to the component in that file (BOM-Link):

```sh
curl -fsS -H "X-Api-Key: $TROMBA_API_KEY" -o sbom.cdx.json \
  "$TROMBA_PORTAL_URL/api/v1/projects/payments/exports/sbom?format=cyclonedx"
curl -fsS -H "X-Api-Key: $TROMBA_API_KEY" -o vex.cdx.json \
  "$TROMBA_PORTAL_URL/api/v1/projects/payments/exports/vex?format=cdx-vex&sbomSerialNumber=$(jq -r .serialNumber sbom.cdx.json)"
```

Without it, packages are named by their package URL. A release always points to its kept SBOMs.

The SBOM address takes `cyclonedx`, `spdx` or `spdx3`. A key for one project gets `403` for every other slug, and a global key `404` for an archived or unknown project. Each download of a CycloneDX SBOM has a new serial number, so keep the two files together.

## What it is evidence for

These files support an assessment. They do not certify anything, and the portal does not claim that they fulfil a law or standard.

| Asked by | What the files supply | What they do not |
| :--- | :--- | :--- |
| US EO 14028, NTIA minimum elements | Supplier of the application, component names, versions, package URLs, timestamp, author | Supplier of each component; links between indirect packages in portal SBOMs |
| EU Cyber Resilience Act, BSI TR-03183-2 | SBOM per release, state of known vulnerabilities | Declaration of conformity, risk assessment, file names and SHA-512 of delivered files. See [CRA](cra.md) |
| FedRAMP | Component list and vulnerability state of the application | Operating system, container and infrastructure scans, POA&M |
| PCI DSS 4.0.1, 6.3.2 and 6.3.3 | Inventory of third-party components, known vulnerabilities | Proof that patches were installed in time, inventory of your own custom software |
| FDA premarket cybersecurity | SBOM, assessment of known vulnerabilities | Support level and end-of-support date of each component, safety risk assessment |
| Customer questionnaires | Both files, for the version the customer has if you use a release | Hardware, firmware, and code that was copied in without a package manager |
