### tromba: policy **FAIL** (fail-on `high`) · assessment `complete`

- Full view · 67 of 67 active findings
- Policy fail · all active findings · 30 blocking out of 67 findings evaluated
- Blocking rules · Severity high or higher (30)
- Local (/tmp/demo/osv-snapshot) · complete · 2026-12-14T13:14:39Z
- Assessment ID 2026-12-14T13:14:39Z/501d070da466fdcd6faeca04

**67 findings** in 20 packages: 3 critical · 27 high · 32 medium · 5 low  
Baseline: **7 new** · 60 existing · 20 resolved  
Coverage: 4/4 projects assessed (100.0%)

#### New in this change (7)

| Severity | Package | Advisory | Fix |
| --- | --- | --- | --- |
| HIGH 7.5 | `body-parser@1.20.3` (npm) | `GHSA-27r3-jxmh-p828` | `>= 1.20.9` |
| HIGH 7.5 | `path-to-regexp@0.1.12` (npm) | `GHSA-37ch-88jc-xwx2` | `>= 0.1.13` |
| MEDIUM 6.3 | `qs@6.13.0` (npm) | `GHSA-4mjr-xmp4-gh2g` | `>= 6.16.0` |
| MEDIUM 6.3 | `qs@6.13.0` (npm) | `GHSA-6pq8-jhm2-2vcw` | `>= 6.16.1` |
| MEDIUM 6.3 | `qs@6.13.0` (npm) | `GHSA-6rw7-vpxm-498p` | `>= 6.14.1` |
| LOW 3.7 | `body-parser@1.20.3` (npm) | `GHSA-v422-hmwv-36x6` | `>= 1.20.6` |
| LOW 3.7 | `qs@6.13.0` (npm) | `GHSA-w7fw-mjwx-w883` | `>= 6.14.2` |

#### Resolved (20)

- ~~`GHSA-27r3-jxmh-p828` `body-parser@1.19.0`~~ (npm, high)
- ~~`GHSA-29mw-wpgm-hmr9` `lodash@4.17.15`~~ (npm, medium)
- ~~`GHSA-35jh-r3h4-6jhm` `lodash@4.17.15`~~ (npm, high)
- ~~`GHSA-37ch-88jc-xwx2` `path-to-regexp@0.1.7`~~ (npm, high)
- ~~`GHSA-4mjr-xmp4-gh2g` `qs@6.7.0`~~ (npm, medium)
- ~~`GHSA-6pq8-jhm2-2vcw` `qs@6.7.0`~~ (npm, medium)
- ~~`GHSA-6rw7-vpxm-498p` `qs@6.7.0`~~ (npm, medium)
- ~~`GHSA-cm22-4g7w-348p` `serve-static@1.14.1`~~ (npm, medium)
- ~~`GHSA-hrpp-h998-j3pp` `qs@6.7.0`~~ (npm, high)
- ~~`GHSA-m6fv-jmcg-4jfg` `send@0.17.1`~~ (npm, medium)
- _...and 10 more_

#### Top actions

| # | Priority | Package | Version | Fix | Change | Advisories |
| ---: | --- | --- | --- | --- | --- | --- |
| 1 | **P0** CRITICAL 9.8 | `System.Drawing.Common` (NuGet) | `4.7.0` | `>= 4.7.2` | patch upgrade | `CVE-2021-24112` |
| 2 | **P0** CRITICAL 9.8 | `minimist` (npm, dev) | `1.2.5` | `>= 1.2.6` | patch upgrade | `CVE-2021-44906` |
| 3 | **P0** CRITICAL 9.4 | `form-data` (npm) | `2.3.3` | `>= 2.5.6` | minor pin | `CVE-2025-7783`, `CVE-2026-12143` |
| 4 | **P1** HIGH 8.8 | `Azure.Identity` (NuGet) | `1.10.0` | `>= 1.11.4` | minor upgrade | `CVE-2023-36414`, `CVE-2024-35255` +1 |
| 5 | **P1** HIGH 8.8 | `node-fetch` (npm) | `2.6.0` | `>= 2.6.7` | patch upgrade | `CVE-2022-0235`, `CVE-2020-15168` |

<details><summary>Remaining 15 actions</summary>

| # | Priority | Package | Version | Fix | Change | Advisories |
| ---: | --- | --- | --- | --- | --- | --- |
| 6 | **P1** HIGH 8.7 | `SixLabors.ImageSharp` (NuGet) | `3.1.0` | `>= 3.2.0` | minor upgrade | `CVE-2024-41131`, `CVE-2025-27598` +11 |
| 7 | **P1** HIGH 8.7 | `Microsoft.Data.SqlClient` (NuGet) | `5.1.0` | `>= 5.1.3` | patch upgrade | `CVE-2024-0056` |
| 8 | **P1** HIGH 8.6 | `axios` (npm) | `0.27.2` | `>= 0.34.0` | minor upgrade | `CVE-2026-44492`, `CVE-2026-44487` +22 |
| 9 | **P1** HIGH 8.1 | `jsonwebtoken` (npm) | `8.5.1` | `>= 9.0.0` | major upgrade | `CVE-2022-23539`, `CVE-2022-23540` +1 |
| 10 | **P1** HIGH 7.5 · NEW | `body-parser` (npm) | `1.20.3` | `>= 1.20.9` | patch pin | `CVE-2026-111181`, `CVE-2026-12590` |
| 11 | **P1** HIGH 7.5 | `Newtonsoft.Json` (NuGet) | `12.0.1` | `>= 13.0.1` | major upgrade | `CVE-2024-21907` |
| 12 | **P1** HIGH 7.5 · NEW | `path-to-regexp` (npm) | `0.1.12` | `>= 0.1.13` | patch pin | `CVE-2024-45296` |
| 13 | **P1** HIGH 7.5 | `uuid` (npm) | `3.4.0` | `>= 11.1.1` | major pin | `CVE-2026-41907` |
| 14 | **P2** MEDIUM 6.8 | `Microsoft.Identity.Client` (NuGet) | `4.54.1` | `>= 4.60.4` | minor pin | `CVE-2024-35255`, `CVE-2024-27086` |
| 15 | **P2** MEDIUM 6.8 | `Microsoft.IdentityModel.JsonWebTokens` (NuGet) | `6.24.0` | `>= 6.34.0` | minor pin | `CVE-2024-21319` |
| 16 | **P2** MEDIUM 6.8 | `System.IdentityModel.Tokens.Jwt` (NuGet) | `6.24.0` | `>= 6.34.0` | minor upgrade | `CVE-2024-21319` |
| 17 | **P2** MEDIUM 6.5 | `tough-cookie` (npm) | `2.5.0` | `>= 4.1.3` | major pin | `CVE-2023-26136` |
| 18 | **P2** MEDIUM 6.3 · NEW | `qs` (npm) | `6.13.0` | `>= 6.16.1` | minor pin | `CVE-2026-82417`, `CVE-2026-110816` +2 |
| 19 | **P2** MEDIUM 6.3 | `qs` (npm) | `6.5.6` | `>= 6.16.0` | minor pin | `CVE-2026-82417`, `CVE-2025-15284` |
| 20 | **P2** MEDIUM 6.1 | `request` (npm) | `2.88.2` | — | no fix | `CVE-2023-28155` |

</details>

<sub>Change: <code>upgrade</code> bumps the direct reference; <code>pin</code> is a transitive dependency (upgrade the parent, or pin/override it); patch / minor / major is the size of the version jump.</sub>

<sub>tromba 0.13.0 · 2026-12-14T13:14:39Z · Local (/tmp/demo/osv-snapshot) · exact-version advisory matches · reachability not evaluated</sub>
