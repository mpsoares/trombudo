# Managed tenant admission limits (2027-01-01)

POST /api/v1/scans can return HTTP 429 ProblemDetails when the tenant has
no upload slot, has exhausted its UTC monthly allowance or cannot create
a new project. A rejection rolls back the scan and any implicit project.
Retry a concurrency rejection when capacity is available. Monthly limits
reset in the next UTC month. Project limits require capacity or a policy
change. Do not retry every 429 immediately.

Request fields, authentication, successful responses and other CLI
surfaces are unchanged. Existing CLI clients can use their HTTP error path.
No CLI source changes are required.
