# Managed module enforcement

On managed installations only, a disabled AI review or AI Fix module returns
403 ProblemDetails before processing a request. This covers the PR review
config and submission routes, AI Fix budget, propose and project findings.
Request formats and successful responses are unchanged. Self-hosted defaults,
offline CLI commands and API key or PAT validation are unchanged.
