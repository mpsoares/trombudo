# AI-assisted pull request review

Both the installation and the project start with reviews off. An Admin can enable the API for selected projects. The provider receives changed lines, nearby context, paths, organization guidance and up to 20 relevant package and advisory entries. Check the provider's data policy before enabling it. Redaction catches common credential patterns and can miss secrets. Review results are advisory and have no effect on scan findings or build gates.

This release provides the portal API. The CLI command, portal screens, usage dashboard, Azure DevOps comments and triage actions are separate follow-ups. Use the API to read results until the project view ships.

## Set up the provider

1. As an Admin, read `GET /api/v1/admin/ai-review/settings`. Save with `PUT` to the same URL. Use a full settings document because omitted options take defaults. Keep `enabled` false while testing. A minimal example follows.
2. Supply `apiKey` through your secured administration client. GET returns only `hasApiKey`. Omitting the key or sending null keeps it. Use `clearApiKey: true` to remove it. Changing the base URL requires a fresh key or an explicit clear. Keep the installation's Data Protection key ring persistent.
3. Send `{}` to `POST /api/v1/admin/ai-review/test-connection`. The probe sends no code and limits output to 16 tokens. Check `ok`, `model`, `latencyMs` and `error`. A draft with a different base URL needs its own key. Probe tokens count toward global usage.
4. Save the settings again with `enabled: true`. Then use `PUT /api/v1/projects/{id}/ai-review/settings` with the project settings below. Use the project UUID here and its slug in pipelines.

```json
{
  "enabled": false,
  "baseUrl": "https://provider.example/v1",
  "model": "deployment-name",
  "authHeaderName": "Authorization",
  "outputTokenParameter": "max_tokens",
  "temperature": 0,
  "snippetRetentionMode": "MetadataOnly",
  "monthlyTokenLimit": 2000000
}
```

The portal appends `/chat/completions` and expects JSON object output. Use `max_completion_tokens` where required and set `temperature` to null to omit it. Authorization uses Bearer. Custom headers send the key directly.

* For [Azure OpenAI deployment URLs](https://learn.microsoft.com/en-us/azure/foundry/openai/reference?view=foundry-classic), use `https://<resource>.openai.azure.com/openai/deployments/<deployment>`, the deployment name as model, `api-key` as header and the supported API version in `apiVersionQuery`.
* For [Ollama](https://docs.ollama.com/api/openai-compatibility), use a reachable address such as `http://ollama:11434/v1` and an installed model supporting JSON output. Set `AiReview__AllowPrivateEndpoints=true` on the backend only for trusted internal deployments. Plain HTTP requires all resolved addresses to be local or private. Prefer HTTPS. The default allows only public HTTPS. The client disables redirects, proxies and cookies and blocks link-local metadata addresses in both modes.

Example project settings follow. The default scope accepts all submitted files. `HotspotsAndDepsOnly` excludes files marked General.

```json
{
  "enabled": true,
  "scopeMode": "AllProdChanges",
  "storeFlaggedSnippets": false,
  "dailyReviewLimit": 20,
  "monthlyTokenLimit": 100000
}
```

## Pipeline preparation

Use a project-scoped pipeline key and the [preflight and upload contract](../contracts/2026-12-28-ai-pr-security-review.md). The following Azure Pipelines checkout makes the target history available for a future CLI diff. It does not submit code.

```yaml
steps:
  - checkout: self
    fetchDepth: 0
```

No Azure DevOps PAT is needed for review submission. Leave `postPrComments` off. Future comment delivery requires an explicit repository binding and a credential with [PR thread write access](https://learn.microsoft.com/en-us/rest/api/azure/devops/git/pull-request-threads/create?view=azure-devops-rest-7.1) (`vso.code_write` in the planned integration).

## Read results and manage retention

Use `GET /api/v1/projects/{id}/ai-reviews?page=1&pageSize=20` and `GET /api/v1/ai-reviews/{reviewId}`. Developers see metadata. The detail response pairs each finding with `hasContent` and `inLatestReview`. A missing finding on a later push keeps its triage state. A newer report can replace the title and content of a shared finding. Earlier sightings preserve the original lines, severity and confidence.

The portal processes full input in memory. In `MetadataOnly`, it discards explanations, fixes and code. To keep them, set the global mode to `FlaggedSnippets` and enable `storeFlaggedSnippets` for the project. Only AppSecAuditor, Auditor and Admin can read stored content. Each flagged hunk is capped at 4,096 UTF-8 bytes. Set `snippetRetentionDays` to 1–365 (default 30). Reusing a cached result never extends the original expiry.

Expired or disallowed content is hidden and cleared by `AiReviewCleanup` every 24 hours. Configure `BackgroundJobs__AiReviewCleanup__Enabled` and `BackgroundJobs__AiReviewCleanup__IntervalHours` or run it from Admin jobs. To remove all stored content immediately, an Admin can call `POST /api/v1/admin/ai-review/purge-snippets`. Disable storage first to prevent new content. The purge preserves metadata and returns the number of findings cleared.

## Limits and troubleshooting

* The global monthly budget defaults to two million tokens. Project monthly limits are optional. Days and months use UTC. Each in-flight request reserves one token per three prompt bytes rounded up, plus the output limit. Leave room for concurrent requests. Reported usage replaces the estimate even for failed calls. Optional `inputCostPerMillionUsd` and `outputCostPerMillionUsd` estimate cost.
* Defaults are 40,960 diff bytes, 15 files and 4,000 output tokens. The maximums are 1 MiB, 500 files and 128,000 output tokens. Increase the output allowance if reviews end in `output_truncated`. Invalid model JSON yields `invalid_model_output`.
* A cache hit costs zero tokens and bypasses quotas. Changes to model, guidance or injected context can cause a cache miss. Check 429 responses for quota exhaustion or a full queue.
* `AiReview__QueueCapacity` defaults to 64, `AiReview__MaxConcurrency` to 2 and `AiReview__RequestTimeoutSeconds` to 120 per attempt. Keep one backend replica. A newer push can supersede a queued review. Restarting loses pending input and marks interrupted reviews `worker_restarted`. Submit again on the next pipeline run.
