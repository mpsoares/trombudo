# Package Scoring

The portal gives every package four scores from 0 to 100: security, activity, popularity and quality. They help to choose packages and to see which ones need attention. They are **information only**: they create no finding and change no health grade, deadline, CRA signal or CI gate.

All packages of active projects in NuGet, npm, PyPI, Maven, Go and Cargo are scored the same way, whether they came from a CLI scan or from an imported SBOM.

## What leaves the portal

> The job sends the **name and version** of each package to public services. This includes your **private packages**, because only the answer tells that a package is not public. If the names of private packages are confidential, turn the sources off (see [Settings](#settings)).

Project names, repository addresses and file paths are never sent. Requests have no account and no key.

| Source | Asked for | Packages |
| :--- | :--- | :--- |
| `https://api.deps.dev/v3/` | releases, license, source repository, stars, forks, [OpenSSF Scorecard](https://scorecard.dev/) | all six ecosystems |
| `https://api.npmjs.org/downloads/` | downloads of the last month | npm |
| `https://azuresearch-usnc.nuget.org/query` | downloads of all time, divided by the months since the first release | NuGet |

The portal also uses what it has: vulnerability findings, known exploitation (KEV), licenses and [package health](package-health.md).

## The scores

A score without data is empty ("—"), not 0. Open the scores of a package to see the reasons for each one.

| Score | Starts from | Then |
| :--- | :--- | :--- |
| Security | 100 | Each known exploited vulnerability −40 (at most −80), critical −30 (−60), high −15 (−45), medium −5 (−20), low −2 (−10). Malware gives 0. |
| Activity | Age of the newest release: 90 days 100, 180 days 85, one year 70, older 45, abandoned 15 | At least 2 releases in two years +10. Abandoned packages get 20 at most. |
| Popularity | Downloads a month on a logarithmic scale: 1,000 is 50, one million is 100 | Stars plus twice the forks count for 40%: 1,000 is 67, 30,000 is 100. |
| Quality | 80 for a public package | No license −15, no link to the source −10, deprecated −35, unlisted −30, name like that of a popular package −50. |

The OpenSSF Scorecard of the source repository, if there is one, counts for 30% of security, 40% of activity and 50% of quality.

The **overall** score is the average of the scores that exist, weighted security 40, quality 25, activity 20, popularity 15.

- **Private packages** are on no public registry. Only their security is scored.
- **Suppressions** do not change the score of a package, because they are a decision about one project.
- **When a package counts as abandoned** is the setting of [package health](package-health.md).

For a **project**, each score is the average of its scored packages. Security is never better than the security health score of the project, so that many good packages do not hide a bad one. `N / M packages scored` shows how much is known.

## Where to see them

- **Project page:** the four scores in the header. The **SBOM Dependencies** tab has them per package, can sort by the lowest, and names the five direct production packages with the lowest overall score.
- **Packages (`/packages`):** per package version, with the same order. An order is enough to search without a name.
- **API:** `GET /api/v1/projects/{id}/score-summary`, and `score` on the items of `GET /api/v1/projects/{id}/dependencies` and `GET /api/v1/packages/search`. Both lists take `maxScore` (0–100, overall) and `sort` (`score`, `security`, `activity`, `popularity`, `quality`; lowest first).

## Settings

**Admin Console → Data Sources & Feeds → Package Scoring**, or `GET` / `PUT /api/v1/package-scoring/settings` (reading: every signed-in user, changing: Admin, in the audit log as `PackageScoring.SettingsUpdated`).

| Setting | When it is off |
| :--- | :--- |
| `enabled` | No scores anywhere. The job does nothing and records `Skipped`. |
| `depsDevEnabled` | deps.dev is not asked. Activity and quality only know what package health found. |
| `registryDownloadsEnabled` | npm and NuGet are not asked for downloads. |

With both sources off nothing is sent, and security is still scored.

## When it runs

`PackageScoreSync` runs every 12 hours, and after an upload or SBOM import that brings new packages. Admins can start it by hand. Settings are under `BackgroundJobs:PackageScoreSync` (see [background jobs](background-jobs.md)).

- Public data is asked for again after 48 hours, or after 6 hours when the last lookup failed. A run handles at most 1,000 packages, those without a score first. A large portal therefore needs some runs until everything is scored.
- **Security is recalculated in every run** for every scored package, from the findings in the portal. A new vulnerability shows in the score after the next run, so up to 12 hours later. The findings themselves are not delayed.
- When a service answers that it is too busy, the run asks it nothing more, and the next run goes on.
- When a lookup fails, the last values stay, and the package says so.

To watch it: **Admin Console → Operations**, and the counter `tromba.package_scoring.fetches` ([monitoring](monitoring.md)).
