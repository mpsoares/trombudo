# Dependency sprawl and upgrade campaigns

## Dependency Sprawl

Open **Dependency Sprawl** under Inventory. It lists packages that active projects use at more than one version, most fragmented first. For example, "12 projects use 7 versions of `Newtonsoft.Json`". Archived projects are ignored. You can inspect packages imported from other ecosystems, but only npm and NuGet packages support campaigns.

- **Versions** is the number of distinct versions in use. **Projects** is how many projects use the package at any version. A project can use several versions of one package, for example through different assemblies or transitive paths.
- **Extra versions in use** adds up, for each package, the versions beyond the first. It is the size of the cleanup.
- **Newest in use** is the highest stable version in inventory, or the highest prerelease when no stable version exists. It ignores filters and does not check what the registry has published.
- Filter by name, ecosystem, owner team (`Unassigned` finds projects with no team), criticality tier and a minimum number of versions. With a team or tier filter, counts include only that scope, so a package used at one version by each of two teams is not fragmented for either.
- Select **Versions** to see which projects use each version, with team, tier and direct or transitive use. Each project appears once per version even when package names differ in case. If the project uses that version both directly and transitively, the breakdown and campaign count it as direct.

## Upgrade campaigns

A campaign moves one package to a target version by a due date. Everyone can read campaigns. AppSec Auditors, Auditors and Admins can start, edit, close and reopen them.

Start one from the **Versions** dialog, which proposes the newest version in use as the target. If none of the installed versions can be compared, enter a valid target yourself. You can also use **New campaign** on **Upgrade Campaigns**. Creating a campaign while viewing **Closed** switches the list to **Active** so you can see it.

The package must be in use by an active project. A package has at most one active campaign. Closed campaigns stay as history, and closing one frees the package for a new campaign.

### How progress is calculated

The portal stores campaign settings and calculates progress from the latest inventory. Expand a campaign to refresh its project list, team totals and completion together.

- Every active project that uses the package is in scope. Projects that adopt the package later join the campaign. Projects that stop using it or are archived leave it, so the percentage can rise without an upgrade.
- A project is **Done** only when every version of the package it uses is at or above the target. A project using `13.0.3` and `12.0.1` is behind a `13.0.3` target.
- Versions use SemVer ordering, so `13.0.3-beta.1` is below `13.0.3`. A version that cannot be parsed never counts as meeting the target.
- A project that is behind is **Overdue** once an active campaign passes its due date. Closed campaigns never show as overdue. The due date is compared with the current UTC date.
- **Completion** is done projects divided by projects in scope, rounded down so it only reads 100% when every project is done. It is blank when no active project uses the package. Each owner team has its own total. Projects with no team are grouped as **Unassigned**.
- Raising the target after progress has been made lowers completion straight away.

A campaign can show an upgrade once a [protected branch scan](protected-branches.md) updates the inventory with the new version.

Campaigns do not create tickets or send alerts. They use no outbound connection.

## API

| Request | Role | Result |
| --- | --- | --- |
| `GET /api/v1/dependencies/fragmentation` with `ecosystem`, `search`, `team`, `tier`, `groupId`, `minVersions`, `page`, `pageSize` | Developer | Fragmented packages, the total and the extra versions |
| `GET /api/v1/dependencies/fragmentation/versions?ecosystem=&name=` | Developer | Projects per version of one package. 404 if no active project uses it |
| `GET /api/v1/upgrade-campaigns` with optional `status` | Developer | Campaigns with completion and per-team progress |
| `GET /api/v1/upgrade-campaigns/{id}` | Developer | The campaign plus every project's status and versions |
| `POST /api/v1/upgrade-campaigns` | AppSec Auditor, Auditor or Admin | 201. 400 for an unknown package, unsupported ecosystem, invalid version or a past due date. 409 if one is already active |
| `PUT /api/v1/upgrade-campaigns/{id}` | AppSec Auditor, Auditor or Admin | Change the target, due date or notes. An unchanged past due date is accepted. 409 when closed |
| `POST /api/v1/upgrade-campaigns/{id}/close` and `/reopen` | AppSec Auditor, Auditor or Admin | 409 if already in that state, or if reopening would duplicate an active campaign |

Each change writes an `UpgradeCampaign.Created`, `Updated`, `Closed` or `Reopened` audit record. The feature adds the `upgrade_campaigns` table (migration `AddUpgradeCampaigns`).
