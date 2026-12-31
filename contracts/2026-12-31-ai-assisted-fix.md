# Portal AI Fix Gateway Contract (`AI-14` / `AI-15`)

* **Change:** Adds three developer PAT-authenticated CLI endpoints for local AI-assisted auto-fix:
  * `GET /api/v1/ai-fix/budget`
  * `POST /api/v1/ai-fix/propose`
  * `GET /api/v1/projects/{slug}/ai-fix/findings`
* **Side:** Portal (`AI-14`, built) and CLI (`AI-15`, built & verified against the examples below).
* **Authentication:** All three endpoints require `Authorization: Bearer tromba_pat_<token>` (`UserPat` scheme, `AUTH-04`) owned by an active `Dev`, `AppSecAuditor`, `Auditor` or `Admin` user whose password change is complete. Pipeline `X-Api-Key`, browser cookie sessions, JWTs, Dev headers and `LicenseAuditor`-only users receive `403`; missing or invalid PATs receive `401`.
* **Compatibility:**
  * Old CLI with new Portal: unaffected (existing scan, policy, sync, reachability and `ai-review` surfaces are untouched).
  * New CLI with old Portal: `404` on `GET /api/v1/ai-fix/budget` tells the CLI that the portal does not support AI Fix; the CLI stops cleanly without sending source code or silently falling back to a direct provider.

## Examples (for `AI-15` client & contract tests)

### 1. `GET /api/v1/ai-fix/budget` — `200 OK`

```json
{
  "configured": true,
  "hasBudget": true,
  "model": "gpt-4.1-mini",
  "userMonthlyTokenLimit": 500000,
  "userMonthlyTokensUsed": 12400,
  "userMonthlyTokensRemaining": 487600,
  "userDailyRequestLimit": 50,
  "userDailyRequestsUsed": 2,
  "globalMonthlyTokenLimit": 5000000,
  "globalMonthlyTokensRemaining": 4950000,
  "maxPatchFiles": 8,
  "maxPayloadBytes": 65536,
  "maxOutputTokens": 4000
}
```

Zero-budget preflight (`hasBudget: false`):

```json
{
  "configured": true,
  "hasBudget": false,
  "model": "gpt-4.1-mini",
  "userMonthlyTokenLimit": 0,
  "userMonthlyTokensUsed": 0,
  "userMonthlyTokensRemaining": 0,
  "userDailyRequestLimit": 50,
  "userDailyRequestsUsed": 0,
  "globalMonthlyTokenLimit": 0,
  "globalMonthlyTokensRemaining": 0,
  "maxPatchFiles": 8,
  "maxPayloadBytes": 65536,
  "maxOutputTokens": 4000
}
```

### 2. `GET /api/v1/projects/{slug}/ai-fix/findings` — `200 OK`

Query parameters: `?branch=<name>&pullRequestKey=<key>&findingId=<uuid>&minSeverity=Critical|High|Medium|Low|Info` (`findingId` repeatable).

```json
[
  {
    "id": "2c84d62a-7b8e-4e82-8e4c-727f6a6d0f11",
    "reviewId": "9a1f20e4-6db1-4a7d-9a4e-57e2715a3b01",
    "commitSha": "7a79ffc1234567890abcdef1234567890abcdef1",
    "filePath": "src/Auth/TokenParser.cs",
    "startLine": 42,
    "endLine": 48,
    "cweId": "CWE-89",
    "severity": "High",
    "confidence": "High",
    "title": "Unsanitized SQL interpolation",
    "triageStatus": "Open",
    "explanation": null,
    "suggestedFix": null,
    "flaggedSnippet": null
  }
]
```

Empty match returns `200 OK` with `[]`. Unknown project returns `404` (`code: "project_not_found"`).

### 3. `POST /api/v1/ai-fix/propose`

#### Request (`UpgradeRepair`)

```json
{
  "projectSlug": "payments-api",
  "mode": "UpgradeRepair",
  "upgrades": [
    { "ecosystem": "nuget", "package": "Newtonsoft.Json", "from": "12.0.3", "to": "13.0.3" }
  ],
  "diagnostics": [
    "src/Serialization/PayloadReader.cs(18,22): error CS0117: 'JsonConvert' does not contain a definition for 'LegacyDeserialize'"
  ],
  "files": [
    {
      "path": "src/Serialization/PayloadReader.cs",
      "startLine": 15,
      "text": "public static Payload Read(string json)\n{\n    return JsonConvert.LegacyDeserialize<Payload>(json);\n}"
    }
  ]
}
```

#### Request (`SecurityFix`)

```json
{
  "projectSlug": "payments-api",
  "mode": "SecurityFix",
  "finding": {
    "id": "2c84d62a-7b8e-4e82-8e4c-727f6a6d0f11",
    "filePath": "src/Auth/TokenParser.cs",
    "startLine": 42,
    "endLine": 48
  },
  "files": [
    {
      "path": "src/Auth/TokenParser.cs",
      "startLine": 38,
      "text": "var sql = $\"SELECT * FROM users WHERE id = '{id}'\";"
    }
  ]
}
```

#### Request (`LocalSecurityScan`)

```json
{
  "mode": "LocalSecurityScan",
  "files": [
    {
      "path": "src/Auth/TokenParser.cs",
      "startLine": 38,
      "text": "var sql = $\"SELECT * FROM users WHERE id = '{id}'\";"
    }
  ]
}
```

#### Success response — `200 OK`

```json
{
  "model": "gpt-4.1-mini",
  "mode": "LocalSecurityScan",
  "patches": [
    {
      "path": "src/Auth/TokenParser.cs",
      "search": "var sql = $\"SELECT * FROM users WHERE id = '{id}'\";",
      "replace": "var sql = \"SELECT * FROM users WHERE id = @id\";",
      "rationale": "Use parameterized query to prevent SQL injection."
    }
  ],
  "findings": [
    {
      "path": "src/Auth/TokenParser.cs",
      "startLine": 38,
      "endLine": 38,
      "title": "SQL injection via string interpolation",
      "severity": "High",
      "cweId": "CWE-89"
    }
  ],
  "usage": {
    "inputTokens": 412,
    "outputTokens": 96,
    "estimatedCostUsd": 0.000248
  },
  "remainingUserMonthlyTokens": 487092
}
```

Empty valid proposal (`200 OK`): `"patches": []`, `"findings": []`.

#### Error responses (`application/problem+json` with stable `code`)

| HTTP | `code` | Meaning |
| :--- | :--- | :--- |
| `400` | *(ValidationProblem)* | Missing/incompatible fields, unsafe path, invalid finding ID, or payload exceeds `maxPayloadBytes`/`maxPatchFiles`. |
| `401` | — | Missing, malformed, expired, revoked, or disabled-account PAT. |
| `403` | `ai_fix_unconfigured` | Provider base URL or model is not configured in Admin AI Review settings. |
| `403` | `ai_fix_no_budget` | Global AI Fix monthly limit or developer monthly limit is `0`. |
| `404` | `project_not_found` | Supplied `projectSlug` does not exist. |
| `429` | `ai_fix_busy` | Another proposal is already in flight for this developer (zero usage charged). |
| `429` | `ai_fix_user_quota_exceeded` | Developer monthly token budget cannot cover the prompt reservation. |
| `429` | `ai_fix_global_quota_exceeded` | Global AI Fix monthly pool cannot cover the prompt reservation. |
| `429` | `ai_fix_daily_limit_exceeded` | Developer UTC daily request limit reached. |
| `502` | `ai_fix_provider_error` | Provider returned a non-2xx status or connection failed. |
| `502` | `ai_fix_output_truncated` | Provider stopped with `finish_reason: "length"`. |
| `502` | `ai_fix_invalid_model_output` | Provider output failed JSON schema or submitted-path validation. |
| `503` | `ai_fix_usage_unavailable` | Usage ledger could not be persisted; reservation remains held for safety. |
| `504` | `ai_fix_provider_timeout` | Provider timed out. |
