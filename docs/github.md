# GitHub Issues and pull request comments

The portal can file tickets as GitHub Issues and post [AI review](ai-pr-review.md) comments on GitHub pull requests. One provider serves the whole company: **None**, **Azure DevOps** or **GitHub**. Only the selected one receives anything. This page covers github.com. GitHub Enterprise Server and custom domains are not supported.

## Set up

You need an Admin account in the portal and an owner of the GitHub organization.

1. In GitHub, [create a GitHub App](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/registering-a-github-app) in the organization. Switch the webhook off. Give it only these repository permissions:

   | Permission | Access | Needed for |
   | :--- | :--- | :--- |
   | Metadata | Read | Everything |
   | Issues | Read and write | Tickets |
   | Pull requests | Read and write | AI review comments |

2. Generate a private key for the app, and note the **App ID**.
3. Install the app on the organization with **Only select repositories**. The number at the end of the installation's address is the **installation ID**.
4. In the portal, open **Integrations & System** (`/admin/integrations`) and enter the App ID, the installation ID and the private key under **GitHub**. The key is stored encrypted and never shown again. The portal checks the connection by reading only. It says which permissions are missing and creates no test issue or comment.
5. Choose a **central repository** if you want one. It is needed for [watchlist](watchlist.md) advisories.
6. Under **GitHub repositories of projects**, bind each project to the repository that holds its code. The portal never guesses it from a scan, a git remote or a pull request.
7. Under **Tickets and pull request comments**, select GitHub and read the preview. It lists projects that cannot create tickets yet, waiting deliveries that will be stopped, and existing tickets. Then confirm.

Saving or checking a connection never selects it. The server must reach `api.github.com` over HTTPS.

## Where things go

| Project setting | New issues | AI review comments |
| :--- | :--- | :--- |
| Repository bound, issues to **Source** (default) | The project's repository | The project's repository |
| Repository bound, issues to **Central** | The central repository | The project's repository |
| No repository, issues to **Central** | The central repository | Not available |
| Issues **Disabled** | Nowhere | The project's repository, if bound |
| Watchlist advisory (no project) | The central repository | Not available |

A missing repository blocks the action and the portal says why. Findings that share one ticket must have the same destination. A ticket that exists always wins: a finding that has one gets no second ticket, also after you change the repository or the provider.

Automation is off until you switch it on. There are three separate switches: automatic issues for a project (with severity, EPSS and KEV conditions), automatic issues for watchlist advisories, and pull request comments for a project.

Tickets show as `owner/repo#123` for GitHub and as `#123` for Azure DevOps.

## Public repositories

The portal refuses to write to a public repository until an Admin allows it, separately for issues and for comments. The form shows which fields become public. Think before you allow it: an issue about a finding that is not fixed yet tells everyone which vulnerable package you use.

A public issue holds the advisory, the package and the fix. A public issue for an AI finding, and a public comment, hold severity, category and location. Project names, deadlines, owners, notes and portal links are left out. No issue or comment holds code, prompts, explanations or suggested fixes, whatever the visibility.

The permission belongs to the repository. It ends when you withdraw it, when the last project stops using the repository, when the installation changes, or when the repository is transferred, removed or changes its visibility. Waiting deliveries then stop. Repositories with *internal* visibility and archived repositories are refused.

## Post review comments

1. Bind the project's repository, and switch on comments there or under **Settings & Onboarding → AI Reviews** of the project. It is the same switch. Minimum severity and the limit for inline comments are on the AI Reviews form.
2. Submit reviews from the pipeline with `provider` set to `GitHub`, the **numeric** repository ID, the pull request number, and the head commit of the pull request. In GitHub Actions `GITHUB_SHA` is a temporary merge commit, so do not use it.

The portal keeps one summary comment per project and pull request and updates it with every commit. Inline comments go only on lines that the pull request adds, and a finding is commented on once. Findings that have no such line are counted in the summary. Comments of people are never changed.

A review for another repository still runs, returns the warning `repository_mismatch`, and posts nothing. The list of reviews shows **Skipped** with the reason if the pull request is closed, has a newer commit, or comes from a fork.

`tromba ai-review` cannot describe a GitHub pull request yet. Until it can, this workflow sends the review itself. Store the pipeline key as the secret `TROMBA_API_KEY`. The runner must be able to reach the portal.

```yaml
name: Tromba AI review
on: pull_request
permissions:
  contents: read
jobs:
  review:
    # Jobs for forks get no secrets, and the portal posts no comments on their pull requests.
    if: github.event.pull_request.head.repo.full_name == github.repository
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          fetch-depth: 0
      - name: Submit the review
        # The review is advice, so a portal that refuses or does not answer must not fail the check.
        continue-on-error: true
        env:
          TROMBA_PORTAL_URL: ${{ vars.TROMBA_PORTAL_URL }}
          TROMBA_PORTAL_PROJECT: ${{ vars.TROMBA_PORTAL_PROJECT }}
          TROMBA_API_KEY: ${{ secrets.TROMBA_API_KEY }}
          BASE_SHA: ${{ github.event.pull_request.base.sha }}
          HEAD_SHA: ${{ github.event.pull_request.head.sha }}
          SOURCE: ${{ github.head_ref }}
          TARGET: ${{ github.base_ref }}
          PR: ${{ github.event.pull_request.number }}
        run: |
          set -euo pipefail
          reviews="$TROMBA_PORTAL_URL/api/v1/projects/$TROMBA_PORTAL_PROJECT/pr-reviews"
          # Send no code when reviews are switched off.
          enabled=$(curl --fail-with-body -sS -H "X-Api-Key: $TROMBA_API_KEY" "$reviews/config" | jq -r .enabled)
          if [ "$enabled" != true ]; then echo "AI reviews are off for this project."; exit 0; fi
          # Send only source code. Adapt the list to your repository.
          git diff --name-only -z --diff-filter=AM "$BASE_SHA...$HEAD_SHA" -- '*.cs' '*.ts' '*.tsx' '*.js' '*.py' '*.java' '*.go' |
            while IFS= read -r -d '' file; do
              git diff -U5 "$BASE_SHA...$HEAD_SHA" -- "$file" | sed -n '/^@@/,$p' |
                jq -Rs --arg path "$file" '{path: $path, priorityBucket: "General", diffHunks: .}'
            done | jq -s --arg sha "$HEAD_SHA" --arg source "$SOURCE" --arg target "$TARGET" --arg pr "$PR" \
              --arg id "$GITHUB_REPOSITORY_ID" --arg name "$GITHUB_REPOSITORY" \
              '{provider: "GitHub", repositoryId: $id, repositoryName: $name, pullRequestId: $pr,
                commitSha: $sha, sourceBranch: $source, targetBranch: $target, files: .}' > review.json
          if [ "$(jq '.files | length' review.json)" = 0 ]; then echo "No source code changed."; exit 0; fi
          curl --fail-with-body -sS -H "X-Api-Key: $TROMBA_API_KEY" -H 'Content-Type: application/json' \
            --data @review.json "$reviews"
```

The workflow sends the changed code of those files to the portal, which removes common secrets and passes it to the AI provider. That removal cannot catch everything. All files are marked `General`, so a project with the scope *Hotspots and dependencies only* reviews none of them. The portal refuses a review that is larger than its [limits](ai-pr-review.md).

## Change the provider

Select another provider and confirm the preview. The change waits for a delivery that is being sent, and is refused if it takes too long. Try again a moment later.

- Existing tickets stay where they are and keep their links. Nothing is copied or closed.
- Waiting deliveries move to **Outbox Dead Letters** with `destination_changed`. They are never sent, also not after you switch back or choose **Retry**. Create the ticket again if you still need it.
- The settings of the other provider stay, so you can go back the same way. **Remove credentials** deletes the GitHub key when you no longer need it.

Select **None** to stop all tickets and comments. Scans and triage continue.

## Solve problems

| What you see | What to do |
| :--- | :--- |
| Missing permissions | Change the permissions of the app in GitHub. An organization owner must then accept them for the installation. |
| The app cannot access this repository | Add the repository to the installation. |
| The repository was transferred, or its owner changed | Open the project's GitHub settings, check the repository and save again. |
| Issues are disabled | Switch on Issues in the repository, or send the issues of the project to the central repository. |
| `destination_changed` in the dead letters | The provider, repository or approval changed after the message was queued. Create the ticket again. |
| GitHub limits requests | Wait. The portal waits as long as GitHub asks and tries again. |
| A delivery with an unknown result | See below. |

GitHub sometimes accepts a request but the answer gets lost. The portal then does not send again, because that could create a second issue. Repeat the same action first. The portal looks for what it created, also among closed issues, and links it. If it finds nothing, look in the repository yourself. When nothing is there, choose **Release** under **GitHub** in the integrations and repeat the action. The provider cannot be changed while such a delivery is open.

## API

All of these need the Admin role. Send the `revision` that you read. A stale one returns 409.

| Request | Purpose |
| :--- | :--- |
| `GET`, `PUT /api/v1/integrations/provider` | Read or change the provider. `PUT` needs `confirmed: true` |
| `POST /api/v1/integrations/provider/preview` | What a change would do |
| `GET`, `PUT /api/v1/integrations/github` | Connection, central repository and its permission |
| `POST /api/v1/integrations/github/test` | Read identity, permissions and repositories |
| `POST /api/v1/integrations/github/deliveries/release` | Give up a delivery with an unknown result |
| `GET`, `PUT /api/v1/integrations/github/projects/{id}` | Repository, issue target, automation and permissions of a project |

The [audit log](suppression-review.md) records `Integration.ProviderChanged`, `GitHub.ConnectionChanged`, `GitHub.BindingChanged`, `GitHub.PublicConsentChanged`, `GitHub.DeliveryReleased`, `GitHub.IssueCreated` and `GitHub.PrCommentUpdated`. Keys, tokens, error texts of GitHub and the texts of issues are never recorded.
