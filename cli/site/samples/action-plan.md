# Security Remediation Plan — shop

- **Scope:** `/tmp/demo/repos/shop`
- Full view · 80 of 80 active findings
- Policy fail · all active findings · 36 blocking out of 80 findings evaluated
- Blocking rules · Severity high or higher (36)
- Local (/tmp/demo/osv-snapshot) · complete · 2026-12-14T13:14:34Z
- Assessment ID 2026-12-14T13:14:34Z/d85fc2ff050c36bad423992a
- **Scanned (UTC):** `2026-12-14T13:14:34Z` | **Source:** Local (/tmp/demo/osv-snapshot)
- **Coverage:** `4/4` projects assessed (`100.0%`)
- **Action Summary:** `25` packages: `20` quick wins (patch/minor), `4` major upgrades, `1` without a published fix; `12` of the fixable ones are transitive (pin or upgrade the parent) — across `3` prod and `1` test projects

| Findings | Critical | High | Medium | Low | Unknown | CISA KEV |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 80 | 3 | 33 | 38 | 6 | 0 | 0 |

## Remediation Queue (highest risk first)

Work top to bottom. Rank is global: KEV, then severity, CVSS score, EPSS, advisory count.

| # | Priority | Package | Version | Fix | Change | Advisories |
| ---: | --- | --- | --- | --- | --- | --- |
| 1 | **P0** CRITICAL 9.8 | `System.Drawing.Common` (NuGet) | `4.7.0` | `>= 4.7.2` | patch upgrade | `CVE-2021-24112` |
| 2 | **P0** CRITICAL 9.8 | `minimist` (npm, dev) | `1.2.5` | `>= 1.2.6` | patch upgrade | `CVE-2021-44906` |
| 3 | **P0** CRITICAL 9.4 | `form-data` (npm) | `2.3.3` | `>= 2.5.6` | minor pin | `CVE-2025-7783`, `CVE-2026-12143` |
| 4 | **P1** HIGH 8.8 | `Azure.Identity` (NuGet) | `1.10.0` | `>= 1.11.4` | minor upgrade | `CVE-2023-36414`, `CVE-2024-35255` +1 |
| 5 | **P1** HIGH 8.8 | `node-fetch` (npm) | `2.6.0` | `>= 2.6.7` | patch upgrade | `CVE-2022-0235`, `CVE-2020-15168` |
| 6 | **P1** HIGH 8.7 | `SixLabors.ImageSharp` (NuGet) | `3.1.0` | `>= 3.2.0` | minor upgrade | `CVE-2024-41131`, `CVE-2025-27598` +11 |
| 7 | **P1** HIGH 8.7 | `body-parser` (npm) | `1.19.0` | `>= 1.20.9` | minor pin | `CVE-2024-45590`, `CVE-2026-111181` +1 |
| 8 | **P1** HIGH 8.7 | `Microsoft.Data.SqlClient` (NuGet) | `5.1.0` | `>= 5.1.3` | patch upgrade | `CVE-2024-0056` |
| 9 | **P1** HIGH 8.6 | `axios` (npm) | `0.27.2` | `>= 0.34.0` | minor upgrade | `CVE-2026-44492`, `CVE-2026-44487` +22 |
| 10 | **P1** HIGH 8.1 | `lodash` (npm) | `4.17.15` | `>= 4.18.0` | minor upgrade | `CVE-2026-4800`, `CVE-2020-8203` +3 |
| 11 | **P1** HIGH 8.1 | `jsonwebtoken` (npm) | `8.5.1` | `>= 9.0.0` | major upgrade | `CVE-2022-23539`, `CVE-2022-23540` +1 |
| 12 | **P1** HIGH 7.7 | `path-to-regexp` (npm) | `0.1.7` | `>= 0.1.13` | patch pin | `CVE-2024-52798`, `CVE-2024-45296` |
| 13 | **P1** HIGH 7.5 | `qs` (npm) | `6.7.0` | `>= 6.16.1` | minor pin | `CVE-2022-24999`, `CVE-2026-82417` +3 |
| 14 | **P1** HIGH 7.5 | `Newtonsoft.Json` (NuGet) | `12.0.1` | `>= 13.0.1` | major upgrade | `CVE-2024-21907` |
| 15 | **P1** HIGH 7.5 | `uuid` (npm) | `3.4.0` | `>= 11.1.1` | major pin | `CVE-2026-41907` |
| 16 | **P2** MEDIUM 6.8 | `Microsoft.Identity.Client` (NuGet) | `4.54.1` | `>= 4.60.4` | minor pin | `CVE-2024-35255`, `CVE-2024-27086` |
| 17 | **P2** MEDIUM 6.8 | `Microsoft.IdentityModel.JsonWebTokens` (NuGet) | `6.24.0` | `>= 6.34.0` | minor pin | `CVE-2024-21319` |
| 18 | **P2** MEDIUM 6.8 | `System.IdentityModel.Tokens.Jwt` (NuGet) | `6.24.0` | `>= 6.34.0` | minor upgrade | `CVE-2024-21319` |
| 19 | **P2** MEDIUM 6.5 | `tough-cookie` (npm) | `2.5.0` | `>= 4.1.3` | major pin | `CVE-2023-26136` |
| 20 | **P2** MEDIUM 6.3 | `qs` (npm) | `6.5.6` | `>= 6.16.0` | minor pin | `CVE-2026-82417`, `CVE-2025-15284` |
| 21 | **P2** MEDIUM 6.1 | `express` (npm) | `4.17.1` | `>= 4.20.0` | minor upgrade | `CVE-2024-29041`, `CVE-2024-43796` |
| 22 | **P2** MEDIUM 6.1 | `request` (npm) | `2.88.2` | — | no fix | `CVE-2023-28155` |
| 23 | **P2** MEDIUM 5.0 | `send` (npm) | `0.17.1` | `>= 0.19.0` | minor pin | `CVE-2024-43799` |
| 24 | **P2** MEDIUM 5.0 | `serve-static` (npm) | `1.14.1` | `>= 1.16.0` | minor pin | `CVE-2024-43800` |
| 25 | **P3** LOW | `cookie` (npm) | `0.4.0` | `>= 0.7.0` | minor pin | `CVE-2024-47764` |

<sub>Change: <code>upgrade</code> bumps the direct reference; <code>pin</code> is a transitive dependency (upgrade the parent, or pin/override it); patch / minor / major is the size of the version jump.</sub>

## Remediation Details

### #1 [P0 · CRITICAL 9.8] `System.Drawing.Common` `4.7.0` → `>= 4.7.2` (PATCH UPGRADE)

- **Ecosystem / Scope:** NuGet (direct) — **1 advisory** (1C)
- **Action:** Direct NuGet patch upgrade (4.7.0 -\> 4.7.2).
- **Key Advisories:**
  - [`GHSA-rxg9-xrhp-64gj / CVE-2021-24112`](https://nvd.nist.gov/vuln/detail/CVE-2021-24112) (CRITICAL 9.8) — .NET Core Remote Code Execution Vulnerability
- **Affected Projects (1 total: 1 prod, 0 test):**
  - [ ] `src/Shop.Worker/Shop.Worker.csproj` `[net10.0]`
- **Suggested Fix:**

```powershell
# Directory.Packages.props (Central Package Management): set the central version
<PackageVersion Include="System.Drawing.Common" Version="4.7.2" />
```

### #2 [P0 · CRITICAL 9.8] `minimist` `1.2.5` → `>= 1.2.6` (PATCH UPGRADE)

- **Ecosystem / Scope:** npm (direct, dev) — **1 advisory** (1C)
- **Action:** Direct npm patch upgrade (1.2.5 -\> 1.2.6).
- **Key Advisories:**
  - [`GHSA-xvch-5gv4-984h / CVE-2021-44906`](https://nvd.nist.gov/vuln/detail/CVE-2021-44906) (CRITICAL 9.8) — Prototype Pollution in minimist
- **Affected Projects (1 total: 1 prod, 0 test):**
  - [ ] `web/package.json`
- **Suggested Fix:**

```powershell
npm --prefix "web" install --save-dev minimist@1.2.6
```

### #3 [P0 · CRITICAL 9.4] `form-data` `2.3.3` → `>= 2.5.6` (MINOR PIN)

- **Ecosystem / Scope:** npm (transitive) — **2 advisories** (1C 1H)
- **Introduced By:** `package.json -> request@2.88.2 -> form-data@2.3.3`
- **Action:** Transitive npm dependency. Update parent dependency or add an npm override \>= 2.5.6 and regenerate package-lock.json.
- **Key Advisories:**
  - [`GHSA-fjxv-7rqg-78g4 / CVE-2025-7783`](https://nvd.nist.gov/vuln/detail/CVE-2025-7783) (CRITICAL 9.4) — form-data uses unsafe random function in form-data for choosing boundary
  - [`GHSA-hmw2-7cc7-3qxx / CVE-2026-12143`](https://nvd.nist.gov/vuln/detail/CVE-2026-12143) (HIGH 8.7) — form-data: CRLF injection in form-data via unescaped multipart field names and filenames
- **Affected Projects (1 total: 1 prod, 0 test):**
  - [ ] `web/package.json`
- **Suggested Fix:**

```powershell
cd "web" && npm update form-data
// Or pin in package.json "overrides": { "form-data": ">=2.5.6" } then run: npm install
```

### #4 [P1 · HIGH 8.8] `Azure.Identity` `1.10.0` → `>= 1.11.4` (MINOR UPGRADE)

- **Ecosystem / Scope:** NuGet (direct) — **3 advisories** (1H 2M)
- **Introduced By:** `Shop.Api.Tests.csproj -> Shop.Api -> Azure.Identity@1.10.0`
- **Action:** Direct NuGet minor upgrade (1.10.0 -\> 1.11.4). Inherited through a project reference (no edit needed): tests/Shop.Api.Tests/Shop.Api.Tests.csproj.
- **Key Advisories:**
  - [`GHSA-5mfx-4wcx-rv27 / CVE-2023-36414`](https://nvd.nist.gov/vuln/detail/CVE-2023-36414) (HIGH 8.8) — Azure Identity SDK Remote Code Execution Vulnerability
  - [`GHSA-m5vv-6r4h-3vj9 / CVE-2024-35255`](https://nvd.nist.gov/vuln/detail/CVE-2024-35255) (MEDIUM 6.8) — Azure Identity Libraries and Microsoft Authentication Library Elevation of Privilege Vulnerability
  - [`GHSA-wvxc-855f-jvrv / CVE-2024-29992`](https://nvd.nist.gov/vuln/detail/CVE-2024-29992) (MEDIUM 5.5) — Azure Identity Library for .NET Information Disclosure Vulnerability
- **Affected Projects (2 total: 1 prod, 1 test):**
  - [ ] `src/Shop.Api/Shop.Api.csproj` `[net10.0]`
  - [ ] `tests/Shop.Api.Tests/Shop.Api.Tests.csproj` `[net10.0]` _(test)_
- **Suggested Fix:**

```powershell
# Directory.Packages.props (Central Package Management): set the central version
<PackageVersion Include="Azure.Identity" Version="1.11.4" />
```

### #5 [P1 · HIGH 8.8] `node-fetch` `2.6.0` → `>= 2.6.7` (PATCH UPGRADE)

- **Ecosystem / Scope:** npm (direct) — **2 advisories** (1H 1L)
- **Action:** Direct npm patch upgrade (2.6.0 -\> 2.6.7).
- **Key Advisories:**
  - [`GHSA-r683-j2x4-v87g / CVE-2022-0235`](https://nvd.nist.gov/vuln/detail/CVE-2022-0235) (HIGH 8.8) — node-fetch forwards secure headers to untrusted sites
  - [`GHSA-w7rc-rwvf-8q5r / CVE-2020-15168`](https://nvd.nist.gov/vuln/detail/CVE-2020-15168) (LOW 2.6) — The \`size\` option isn't honored after following a redirect in node-fetch
- **Affected Projects (1 total: 1 prod, 0 test):**
  - [ ] `web/package.json`
- **Suggested Fix:**

```powershell
npm --prefix "web" install node-fetch@2.6.7
```

### #6 [P1 · HIGH 8.7] `SixLabors.ImageSharp` `3.1.0` → `>= 3.2.0` (MINOR UPGRADE)

- **Ecosystem / Scope:** NuGet (direct) — **13 advisories** (7H 6M)
- **Action:** Direct NuGet minor upgrade (3.1.0 -\> 3.2.0).
- **Key Advisories:**
  - [`GHSA-63p8-c4ww-9cg7 / CVE-2024-41131`](https://nvd.nist.gov/vuln/detail/CVE-2024-41131) (HIGH 8.7) — SixLabors ImageSharp Out-of-bounds Write
  - [`GHSA-2cmq-823j-5qj8 / CVE-2025-27598`](https://nvd.nist.gov/vuln/detail/CVE-2025-27598) (HIGH 7.5) — Out-of-bounds Write in SixLabors ImageSharp
  - [`GHSA-j3p4-wp97-rph4 / CVE-2026-106113`](https://nvd.nist.gov/vuln/detail/CVE-2026-106113) (HIGH 7.5) — ImageSharp: HistogramEqualization uses an unvalidated luminance as an unchecked histogram index
  - _...and 10 additional advisories resolved by this upgrade_
- **Affected Projects (1 total: 1 prod, 0 test):**
  - [ ] `src/Shop.Worker/Shop.Worker.csproj` `[net10.0]`
- **Suggested Fix:**

```powershell
# Directory.Packages.props (Central Package Management): set the central version
<PackageVersion Include="SixLabors.ImageSharp" Version="3.2.0" />
```

### #7 [P1 · HIGH 8.7] `body-parser` `1.19.0` → `>= 1.20.9` (MINOR PIN)

- **Ecosystem / Scope:** npm (transitive) — **3 advisories** (2H 1L)
- **Introduced By:** `package.json -> express@4.17.1 -> body-parser@1.19.0`
- **Action:** Transitive npm dependency. Update parent dependency or add an npm override \>= 1.20.9 and regenerate package-lock.json.
- **Key Advisories:**
  - [`GHSA-qwcr-r2fm-qrc7 / CVE-2024-45590`](https://nvd.nist.gov/vuln/detail/CVE-2024-45590) (HIGH 8.7) — body-parser vulnerable to denial of service when url encoding is enabled
  - [`GHSA-27r3-jxmh-p828 / CVE-2026-111181`](https://nvd.nist.gov/vuln/detail/CVE-2026-111181) (HIGH 7.5) — body-parser vulnerable to Denial of Service via trailing bytes after a compressed request body
  - [`GHSA-v422-hmwv-36x6 / CVE-2026-12590`](https://nvd.nist.gov/vuln/detail/CVE-2026-12590) (LOW 3.7) — body-parser vulnerable to denial of service when invalid limit value silently disables size enforcement
- **Affected Projects (1 total: 1 prod, 0 test):**
  - [ ] `web/package.json`
- **Suggested Fix:**

```powershell
cd "web" && npm update body-parser
// Or pin in package.json "overrides": { "body-parser": ">=1.20.9" } then run: npm install
```

### #8 [P1 · HIGH 8.7] `Microsoft.Data.SqlClient` `5.1.0` → `>= 5.1.3` (PATCH UPGRADE)

- **Ecosystem / Scope:** NuGet (direct) — **1 advisory** (1H)
- **Introduced By:** `Shop.Api.Tests.csproj -> Shop.Api -> Microsoft.Data.SqlClient@5.1.0`
- **Action:** Direct NuGet patch upgrade (5.1.0 -\> 5.1.3). Inherited through a project reference (no edit needed): tests/Shop.Api.Tests/Shop.Api.Tests.csproj.
- **Key Advisories:**
  - [`GHSA-98g6-xh36-x2p7 / CVE-2024-0056`](https://nvd.nist.gov/vuln/detail/CVE-2024-0056) (HIGH 8.7) — Microsoft.Data.SqlClient and System.Data.SqlClient vulnerable to SQL Data Provider Security Feature Bypass
- **Affected Projects (2 total: 1 prod, 1 test):**
  - [ ] `src/Shop.Api/Shop.Api.csproj` `[net10.0]`
  - [ ] `tests/Shop.Api.Tests/Shop.Api.Tests.csproj` `[net10.0]` _(test)_
- **Suggested Fix:**

```powershell
# Directory.Packages.props (Central Package Management): set the central version
<PackageVersion Include="Microsoft.Data.SqlClient" Version="5.1.3" />
```

### #9 [P1 · HIGH 8.6] `axios` `0.27.2` → `>= 0.34.0` (MINOR UPGRADE)

- **Ecosystem / Scope:** npm (direct) — **24 advisories** (11H 12M 1L)
- **Action:** Direct npm minor upgrade (0.27.2 -\> 0.34.0).
- **Key Advisories:**
  - [`GHSA-pjwm-pj3p-43mv / CVE-2026-44492`](https://nvd.nist.gov/vuln/detail/CVE-2025-62718) (HIGH 8.6) — axios's shouldBypassProxy does not recognize IPv4-mapped IPv6 addresses, allowing NO\_PROXY bypass (incomplete fix for CVE-2025-62718)
  - [`GHSA-p92q-9vqr-4j8v / CVE-2026-44487`](https://nvd.nist.gov/vuln/detail/CVE-2026-44487) (HIGH 8.2) — Axios: Proxy-Authorization Credential Leak to Origin Server Across HTTP-to-HTTPS Redirect in Axios Node.js HTTP Adapter
  - [`GHSA-jr5f-v2jv-69x6 / CVE-2025-27152`](https://nvd.nist.gov/vuln/detail/CVE-2025-27152) (HIGH 7.7) — axios Requests Vulnerable To Possible SSRF and Credential Leakage via Absolute URL
  - _...and 21 additional advisories resolved by this upgrade_
- **Affected Projects (1 total: 1 prod, 0 test):**
  - [ ] `web/package.json`
- **Suggested Fix:**

```powershell
npm --prefix "web" install axios@0.34.0
```

### #10 [P1 · HIGH 8.1] `lodash` `4.17.15` → `>= 4.18.0` (MINOR UPGRADE)

- **Ecosystem / Scope:** npm (direct) — **5 advisories** (3H 2M)
- **Action:** Direct npm minor upgrade (4.17.15 -\> 4.18.0).
- **Key Advisories:**
  - [`GHSA-r5fr-rjxr-66jc / CVE-2026-4800`](https://github.com/advisories/GHSA-35jh-r3h4-6jhm) (HIGH 8.1) — lodash vulnerable to Code Injection via \`\_.template\` imports key names
  - [`GHSA-p6mc-m468-83gw / CVE-2020-8203`](https://nvd.nist.gov/vuln/detail/CVE-2020-8203) (HIGH 7.4) — Prototype Pollution in lodash
  - [`GHSA-35jh-r3h4-6jhm / CVE-2021-23337`](https://nvd.nist.gov/vuln/detail/CVE-2021-23337) (HIGH 7.2) — Command Injection in lodash
  - _...and 2 additional advisories resolved by this upgrade_
- **Affected Projects (1 total: 1 prod, 0 test):**
  - [ ] `web/package.json`
- **Suggested Fix:**

```powershell
npm --prefix "web" install lodash@4.18.0
```

### #11 [P1 · HIGH 8.1] `jsonwebtoken` `8.5.1` → `>= 9.0.0` (MAJOR UPGRADE)

- **Ecosystem / Scope:** npm (direct) — **3 advisories** (1H 2M)
- **Action:** Direct npm major upgrade (8.5.1 -\> 9.0.0). Review changelog for breaking changes before merging.
- **Key Advisories:**
  - [`GHSA-8cf7-32gw-wr33 / CVE-2022-23539`](https://nvd.nist.gov/vuln/detail/CVE-2022-23539) (HIGH 8.1) — jsonwebtoken unrestricted key type could lead to legacy keys usage
  - [`GHSA-qwph-4952-7xr6 / CVE-2022-23540`](https://nvd.nist.gov/vuln/detail/CVE-2022-23540) (MEDIUM 6.4) — jsonwebtoken vulnerable to signature validation bypass due to insecure default algorithm in jwt.verify()
  - [`GHSA-hjrf-2m68-5959 / CVE-2022-23541`](https://nvd.nist.gov/vuln/detail/CVE-2022-23541) (MEDIUM 5.0) — jsonwebtoken's insecure implementation of key retrieval function could lead to Forgeable Public/Private Tokens from RSA to HMAC
- **Affected Projects (1 total: 1 prod, 0 test):**
  - [ ] `web/package.json`
- **Suggested Fix:**

```powershell
npm --prefix "web" install jsonwebtoken@9.0.0
```

### #12 [P1 · HIGH 7.7] `path-to-regexp` `0.1.7` → `>= 0.1.13` (PATCH PIN)

- **Ecosystem / Scope:** npm (transitive) — **2 advisories** (2H)
- **Introduced By:** `package.json -> express@4.17.1 -> path-to-regexp@0.1.7`
- **Action:** Transitive npm dependency. Update parent dependency or add an npm override \>= 0.1.13 and regenerate package-lock.json.
- **Key Advisories:**
  - [`GHSA-rhx6-c78j-4q9w / CVE-2024-52798`](https://nvd.nist.gov/vuln/detail/CVE-2024-52798) (HIGH 7.7) — path-to-regexp contains a ReDoS
  - [`GHSA-37ch-88jc-xwx2 / CVE-2024-45296`](https://github.com/advisories/GHSA-9wv6-86v2-598j) (HIGH 7.5) — path-to-regexp vulnerable to Regular Expression Denial of Service via multiple route parameters
- **Affected Projects (1 total: 1 prod, 0 test):**
  - [ ] `web/package.json`
- **Suggested Fix:**

```powershell
cd "web" && npm update path-to-regexp
// Or pin in package.json "overrides": { "path-to-regexp": ">=0.1.13" } then run: npm install
```

### #13 [P1 · HIGH 7.5] `qs` `6.7.0` → `>= 6.16.1` (MINOR PIN)

- **Ecosystem / Scope:** npm (transitive) — **5 advisories** (1H 3M 1L)
- **Introduced By:** `package.json -> express@4.17.1 -> qs@6.7.0`
- **Action:** Transitive npm dependency. Update parent dependency or add an npm override \>= 6.16.1 and regenerate package-lock.json.
- **Key Advisories:**
  - [`GHSA-hrpp-h998-j3pp / CVE-2022-24999`](https://nvd.nist.gov/vuln/detail/CVE-2022-24999) (HIGH 7.5) — qs vulnerable to Prototype Pollution
  - [`GHSA-4mjr-xmp4-gh2g / CVE-2026-82417`](https://nvd.nist.gov/vuln/detail/CVE-2026-82417) (MEDIUM 6.3) — qs: Denial of Service via Attacker Controlled isBuffer
  - [`GHSA-6pq8-jhm2-2vcw / CVE-2026-110816`](https://nvd.nist.gov/vuln/detail/CVE-2026-110816) (MEDIUM 6.3) — qs : qs.stringify with arrayFormat 'comma' throws an uncaught TypeError on array elements carrying a non-callable own toString (DoS)
  - _...and 2 additional advisories resolved by this upgrade_
- **Affected Projects (1 total: 1 prod, 0 test):**
  - [ ] `web/package.json`
- **Suggested Fix:**

```powershell
cd "web" && npm update qs
// Or pin in package.json "overrides": { "qs": ">=6.16.1" } then run: npm install
```

### #14 [P1 · HIGH 7.5] `Newtonsoft.Json` `12.0.1` → `>= 13.0.1` (MAJOR UPGRADE)

- **Ecosystem / Scope:** NuGet (direct) — **1 advisory** (1H)
- **Action:** Direct NuGet major upgrade (12.0.1 -\> 13.0.1). Review release notes for breaking API changes before merging.
- **Key Advisories:**
  - [`GHSA-5crp-9r3c-p9vr / CVE-2024-21907`](https://github.com/advisories/GHSA-5crp-9r3c-p9vr) (HIGH 7.5) — Improper Handling of Exceptional Conditions in Newtonsoft.Json
- **Affected Projects (2 total: 2 prod, 0 test):**
  - [ ] `src/Shop.Api/Shop.Api.csproj` `[net10.0]`
  - [ ] `src/Shop.Worker/Shop.Worker.csproj` `[net10.0]`
- **Suggested Fix:**

```powershell
# Directory.Packages.props (Central Package Management): set the central version
<PackageVersion Include="Newtonsoft.Json" Version="13.0.1" />
```

### #15 [P1 · HIGH 7.5] `uuid` `3.4.0` → `>= 11.1.1` (MAJOR PIN)

- **Ecosystem / Scope:** npm (transitive) — **1 advisory** (1H)
- **Introduced By:** `package.json -> request@2.88.2 -> uuid@3.4.0`
- **Action:** Transitive npm dependency. Update parent dependency or add an npm override \>= 11.1.1 and regenerate package-lock.json.
- **Key Advisories:**
  - [`GHSA-w5hq-g745-h8pq / CVE-2026-41907`](https://nvd.nist.gov/vuln/detail/CVE-2026-41907) (HIGH 7.5) — uuid: Missing buffer bounds check in v3/v5/v6 when buf is provided
- **Affected Projects (1 total: 1 prod, 0 test):**
  - [ ] `web/package.json`
- **Suggested Fix:**

```powershell
cd "web" && npm update uuid
// Or pin in package.json "overrides": { "uuid": ">=11.1.1" } then run: npm install
```

### #16 [P2 · MEDIUM 6.8] `Microsoft.Identity.Client` `4.54.1` → `>= 4.60.4` (MINOR PIN)

- **Ecosystem / Scope:** NuGet (transitive) — **2 advisories** (1M 1L)
- **Introduced By:** `Shop.Api.csproj -> Azure.Identity@1.10.0 -> Microsoft.Identity.Client@4.54.1`
- **Action:** Transitive NuGet dependency. Prefer upgrading the parent package that pulls in Microsoft.Identity.Client; otherwise pin Microsoft.Identity.Client \>= 4.60.4 as shown and re-run dotnet restore.
- **Key Advisories:**
  - [`GHSA-m5vv-6r4h-3vj9 / CVE-2024-35255`](https://nvd.nist.gov/vuln/detail/CVE-2024-35255) (MEDIUM 6.8) — Azure Identity Libraries and Microsoft Authentication Library Elevation of Privilege Vulnerability
  - [`GHSA-x674-v45j-fwxw / CVE-2024-27086`](https://nvd.nist.gov/vuln/detail/CVE-2024-27086) (LOW 3.9) — MSAL.NET applications targeting Xamarin Android and .NET Android (MAUI) susceptible to local denial of service
- **Affected Projects (2 total: 1 prod, 1 test):**
  - [ ] `src/Shop.Api/Shop.Api.csproj` `[net10.0]`
  - [ ] `tests/Shop.Api.Tests/Shop.Api.Tests.csproj` `[net10.0]` _(test)_
- **Suggested Fix:**

```powershell
dotnet nuget why "src/Shop.Api/Shop.Api.csproj" Microsoft.Identity.Client   # shows which package pulls it in
# Directory.Packages.props (Central Package Management): pin the transitive version
<PackageVersion Include="Microsoft.Identity.Client" Version="4.60.4" />
<CentralPackageTransitivePinningEnabled>true</CentralPackageTransitivePinningEnabled>   <!-- in a PropertyGroup, if not already set -->
```

### #17 [P2 · MEDIUM 6.8] `Microsoft.IdentityModel.JsonWebTokens` `6.24.0` → `>= 6.34.0` (MINOR PIN)

- **Ecosystem / Scope:** NuGet (transitive) — **1 advisory** (1M)
- **Introduced By:** `Shop.Api.csproj -> Microsoft.Data.SqlClient@5.1.0 -> Microsoft.IdentityModel.JsonWebTokens@6.24.0`
- **Action:** Transitive NuGet dependency. Prefer upgrading the parent package that pulls in Microsoft.IdentityModel.JsonWebTokens; otherwise pin Microsoft.IdentityModel.JsonWebTokens \>= 6.34.0 as shown and re-run dotnet restore.
- **Key Advisories:**
  - [`GHSA-59j7-ghrg-fj52 / CVE-2024-21319`](https://github.com/AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet/security/advisories/GHSA-8g9c-28fc-mcx2) (MEDIUM 6.8) — Microsoft ASP.NET Core project templates vulnerable to denial of service
- **Affected Projects (2 total: 1 prod, 1 test):**
  - [ ] `src/Shop.Api/Shop.Api.csproj` `[net10.0]`
  - [ ] `tests/Shop.Api.Tests/Shop.Api.Tests.csproj` `[net10.0]` _(test)_
- **Suggested Fix:**

```powershell
dotnet nuget why "src/Shop.Api/Shop.Api.csproj" Microsoft.IdentityModel.JsonWebTokens   # shows which package pulls it in
# Directory.Packages.props (Central Package Management): pin the transitive version
<PackageVersion Include="Microsoft.IdentityModel.JsonWebTokens" Version="6.34.0" />
<CentralPackageTransitivePinningEnabled>true</CentralPackageTransitivePinningEnabled>   <!-- in a PropertyGroup, if not already set -->
```

### #18 [P2 · MEDIUM 6.8] `System.IdentityModel.Tokens.Jwt` `6.24.0` → `>= 6.34.0` (MINOR UPGRADE)

- **Ecosystem / Scope:** NuGet (direct) — **1 advisory** (1M)
- **Introduced By:** `Shop.Api.Tests.csproj -> Shop.Api -> System.IdentityModel.Tokens.Jwt@6.24.0`
- **Action:** Direct NuGet minor upgrade (6.24.0 -\> 6.34.0). Inherited through a project reference (no edit needed): tests/Shop.Api.Tests/Shop.Api.Tests.csproj.
- **Key Advisories:**
  - [`GHSA-59j7-ghrg-fj52 / CVE-2024-21319`](https://github.com/AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet/security/advisories/GHSA-8g9c-28fc-mcx2) (MEDIUM 6.8) — Microsoft ASP.NET Core project templates vulnerable to denial of service
- **Affected Projects (2 total: 1 prod, 1 test):**
  - [ ] `src/Shop.Api/Shop.Api.csproj` `[net10.0]`
  - [ ] `tests/Shop.Api.Tests/Shop.Api.Tests.csproj` `[net10.0]` _(test)_
- **Suggested Fix:**

```powershell
# Directory.Packages.props (Central Package Management): set the central version
<PackageVersion Include="System.IdentityModel.Tokens.Jwt" Version="6.34.0" />
```

### #19 [P2 · MEDIUM 6.5] `tough-cookie` `2.5.0` → `>= 4.1.3` (MAJOR PIN)

- **Ecosystem / Scope:** npm (transitive) — **1 advisory** (1M)
- **Introduced By:** `package.json -> request@2.88.2 -> tough-cookie@2.5.0`
- **Action:** Transitive npm dependency. Update parent dependency or add an npm override \>= 4.1.3 and regenerate package-lock.json.
- **Key Advisories:**
  - [`GHSA-72xf-g2v4-qvf3 / CVE-2023-26136`](https://nvd.nist.gov/vuln/detail/CVE-2023-26136) (MEDIUM 6.5) — tough-cookie Prototype Pollution vulnerability
- **Affected Projects (1 total: 1 prod, 0 test):**
  - [ ] `web/package.json`
- **Suggested Fix:**

```powershell
cd "web" && npm update tough-cookie
// Or pin in package.json "overrides": { "tough-cookie": ">=4.1.3" } then run: npm install
```

### #20 [P2 · MEDIUM 6.3] `qs` `6.5.6` → `>= 6.16.0` (MINOR PIN)

- **Ecosystem / Scope:** npm (transitive) — **2 advisories** (2M)
- **Introduced By:** `package.json -> request@2.88.2 -> qs@6.5.6`
- **Action:** Transitive npm dependency. Update parent dependency or add an npm override \>= 6.16.0 and regenerate package-lock.json.
- **Key Advisories:**
  - [`GHSA-4mjr-xmp4-gh2g / CVE-2026-82417`](https://nvd.nist.gov/vuln/detail/CVE-2026-82417) (MEDIUM 6.3) — qs: Denial of Service via Attacker Controlled isBuffer
  - [`GHSA-6rw7-vpxm-498p / CVE-2025-15284`](https://nvd.nist.gov/vuln/detail/CVE-2025-15284) (MEDIUM 6.3) — qs's arrayLimit bypass in its bracket notation allows DoS via memory exhaustion
- **Affected Projects (1 total: 1 prod, 0 test):**
  - [ ] `web/package.json`
- **Suggested Fix:**

```powershell
cd "web" && npm update qs
// Or pin in package.json "overrides": { "qs": ">=6.16.0" } then run: npm install
```

### #21 [P2 · MEDIUM 6.1] `express` `4.17.1` → `>= 4.20.0` (MINOR UPGRADE)

- **Ecosystem / Scope:** npm (direct) — **2 advisories** (2M)
- **Action:** Direct npm minor upgrade (4.17.1 -\> 4.20.0).
- **Key Advisories:**
  - [`GHSA-rv95-896h-c2vc / CVE-2024-29041`](https://nvd.nist.gov/vuln/detail/CVE-2024-29041) (MEDIUM 6.1) — Express.js Open Redirect in malformed URLs
  - [`GHSA-qw6h-vgh9-j6wx / CVE-2024-43796`](https://nvd.nist.gov/vuln/detail/CVE-2024-43796) (MEDIUM 5.0) — express vulnerable to XSS via response.redirect()
- **Affected Projects (1 total: 1 prod, 0 test):**
  - [ ] `web/package.json`
- **Suggested Fix:**

```powershell
npm --prefix "web" install express@4.20.0
```

### #22 [P2 · MEDIUM 6.1] `request` `2.88.2` → no published fix

- **Ecosystem / Scope:** npm (direct) — **1 advisory** (1M)
- **Action:** No published fixed version is listed by the advisory source. Evaluate whether the vulnerable code path is reachable, apply vendor mitigations, or replace the package.
- **Key Advisories:**
  - [`GHSA-p8p7-x288-28g6 / CVE-2023-28155`](https://nvd.nist.gov/vuln/detail/CVE-2023-28155) (MEDIUM 6.1) — Server-Side Request Forgery in Request
- **Affected Projects (1 total: 1 prod, 0 test):**
  - [ ] `web/package.json`

### #23 [P2 · MEDIUM 5.0] `send` `0.17.1` → `>= 0.19.0` (MINOR PIN)

- **Ecosystem / Scope:** npm (transitive) — **1 advisory** (1M)
- **Introduced By:** `package.json -> express@4.17.1 -> send@0.17.1`
- **Action:** Transitive npm dependency. Update parent dependency or add an npm override \>= 0.19.0 and regenerate package-lock.json.
- **Key Advisories:**
  - [`GHSA-m6fv-jmcg-4jfg / CVE-2024-43799`](https://nvd.nist.gov/vuln/detail/CVE-2024-43799) (MEDIUM 5.0) — send vulnerable to template injection that can lead to XSS
- **Affected Projects (1 total: 1 prod, 0 test):**
  - [ ] `web/package.json`
- **Suggested Fix:**

```powershell
cd "web" && npm update send
// Or pin in package.json "overrides": { "send": ">=0.19.0" } then run: npm install
```

### #24 [P2 · MEDIUM 5.0] `serve-static` `1.14.1` → `>= 1.16.0` (MINOR PIN)

- **Ecosystem / Scope:** npm (transitive) — **1 advisory** (1M)
- **Introduced By:** `package.json -> express@4.17.1 -> serve-static@1.14.1`
- **Action:** Transitive npm dependency. Update parent dependency or add an npm override \>= 1.16.0 and regenerate package-lock.json.
- **Key Advisories:**
  - [`GHSA-cm22-4g7w-348p / CVE-2024-43800`](https://nvd.nist.gov/vuln/detail/CVE-2024-43800) (MEDIUM 5.0) — serve-static vulnerable to template injection that can lead to XSS
- **Affected Projects (1 total: 1 prod, 0 test):**
  - [ ] `web/package.json`
- **Suggested Fix:**

```powershell
cd "web" && npm update serve-static
// Or pin in package.json "overrides": { "serve-static": ">=1.16.0" } then run: npm install
```

### #25 [P3 · LOW] `cookie` `0.4.0` → `>= 0.7.0` (MINOR PIN)

- **Ecosystem / Scope:** npm (transitive) — **1 advisory** (1L)
- **Introduced By:** `package.json -> express@4.17.1 -> cookie@0.4.0`
- **Action:** Transitive npm dependency. Update parent dependency or add an npm override \>= 0.7.0 and regenerate package-lock.json.
- **Key Advisories:**
  - [`GHSA-pxg6-pf52-xh8x / CVE-2024-47764`](https://github.com/jshttp/cookie/security/advisories/GHSA-pxg6-pf52-xh8x) (LOW) — cookie accepts cookie name, path, and domain with out of bounds characters
- **Affected Projects (1 total: 1 prod, 0 test):**
  - [ ] `web/package.json`
- **Suggested Fix:**

```powershell
cd "web" && npm update cookie
// Or pin in package.json "overrides": { "cookie": ">=0.7.0" } then run: npm install
```

## Definition of Done

- [ ] Update package versions and regenerate lockfiles/assets (`dotnet restore` / `npm install`)
- [ ] Build and verify automated unit/integration tests pass
- [ ] Re-run verification and confirm policy passes (exit code `0`):

```powershell
tromba scan "/tmp/demo/repos/shop" --fail-on high --no-tui
```

## License Inventory (171 packages)

- Permissive: `160` | Weak-Copyleft: `0` | Strong-Copyleft: `0` | Proprietary: `0` | Unknown: `11`

---
_Results apply strictly to the assessed local dependency inventories listed in this report, queried against the configured advisory source at the scan timestamp. Excluded, unassessed, unsupported, failed, and unresolved items are outside scanned coverage._  
_A finding indicates that an exact resolved package version matches a published advisory. Code reachability was not evaluated for this scan (enable with --reachability). Tromba does not evaluate exploitability or upgrade compatibility._
