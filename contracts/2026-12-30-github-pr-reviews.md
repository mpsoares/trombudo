# GitHub pull request reviews

* **Change:** `POST /api/v1/projects/{slug}/pr-reviews` keeps its fields. With `"provider": "GitHub"` they now have a fixed meaning, because the portal can post comments on the pull request:
  * `repositoryId`: the numeric ID of the **base** repository as a decimal string, for example `"123456789"` (`GITHUB_REPOSITORY_ID`).
  * `repositoryName`: `owner/name`, for display only.
  * `pullRequestId`: the pull request number as a decimal string, greater than zero.
  * `commitSha`: the exact head commit of the pull request. Never the temporary merge commit that GitHub Actions has in `GITHUB_SHA`.
* A review whose provider, repository or number does not match the project's binding still runs. Its response carries the existing warning `repository_mismatch`, and no comment is posted. `AzureDevOps` and `Unknown` behave as before. There are no new required fields and no changes to status codes.
* **Side:** Portal, `GH-01`. The CLI side is `GH-02`.
* **Compatibility:** An older CLI labels an explicit pull request ID as Azure DevOps, so its reviews of GitHub pull requests run without comments. A newer CLI that sends `GitHub` works with an older portal, which accepts the value but posts nothing. Release the portal first.
