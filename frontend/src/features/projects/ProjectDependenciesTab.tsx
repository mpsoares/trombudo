import { ReferenceLinks } from '@/components/ReferenceLinks'
import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Search, ShieldAlert } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { HashList, ScopeBadges, ScopeFilterSelect } from '@/features/assessment/Assessment'
import { ComponentMultiSelect } from '@/features/projects/ComponentPrimitives'
import {
  HealthFilterSelect,
  PackageHealthBadges,
  usePackageHealthSettings,
  type HealthFilterValue,
} from '@/features/packages/PackageHealthBadges'
import {
  PackageScores,
  ProjectScores,
  ScoreSortSelect,
  usePackageScoreSettings,
  type ScoreSort,
} from '@/features/packages/PackageScores'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { formatDateTime, severityBadgeClass, toNumber } from '@/lib/format'

const PAGE_SIZE = 50

export function ProjectDependenciesTab({
  projectId,
  componentId,
}: {
  projectId: string
  /** Shows only this component's packages, without the component filter. */
  componentId?: string
}) {
  const [searchInput, setSearchInput] = useState('')
  const [submittedSearch, setSubmittedSearch] = useState('')
  const [ecosystem, setEcosystem] = useState('')
  const [licenseInput, setLicenseInput] = useState('')
  const [submittedLicense, setSubmittedLicense] = useState('')
  const [relation, setRelation] = useState<'' | 'direct' | 'transitive'>('')
  const [vulnerableOnly, setVulnerableOnly] = useState(false)
  const [scope, setScope] = useState('')
  const [excludedOnly, setExcludedOnly] = useState(false)
  const [selectedComponentIds, setSelectedComponentIds] = useState<string[]>([])
  const [healthFilter, setHealthFilter] = useState<HealthFilterValue>('')
  const [sort, setSort] = useState<ScoreSort>('')
  const [page, setPage] = useState(1)

  const componentIdParam =
    componentId ?? (selectedComponentIds.length > 0 ? selectedComponentIds.join(',') : undefined)

  const healthSettingsQuery = usePackageHealthSettings()
  const healthEnabled = healthSettingsQuery.data?.enabled === true
  const activeHealthFilter = healthEnabled ? healthFilter : ''

  const scoringEnabled = usePackageScoreSettings().data?.enabled === true
  const activeSort = scoringEnabled ? sort : ''

  const healthSummaryQuery = useQuery({
    queryKey: ['projects', projectId, 'package-health'],
    enabled: healthEnabled,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/projects/{id}/package-health', {
        params: { path: { id: projectId } },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load package health summary'))
      }
      return data
    },
  })

  const depsQuery = useQuery({
    queryKey: [
      'projects',
      projectId,
      'dependencies',
      {
        search: submittedSearch,
        ecosystem,
        license: submittedLicense,
        relation,
        vulnerableOnly,
        scope,
        excludedOnly,
        componentId: componentIdParam,
        health: activeHealthFilter,
        sort: activeSort,
        page,
        pageSize: PAGE_SIZE,
      },
    ],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/projects/{id}/dependencies', {
        params: {
          path: { id: projectId },
          query: {
            search: submittedSearch || undefined,
            ecosystem: ecosystem || undefined,
            license: submittedLicense || undefined,
            isTransitive: relation === '' ? undefined : relation === 'transitive',
            vulnerableOnly: vulnerableOnly ? true : undefined,
            scope: scope || undefined,
            excluded: excludedOnly ? true : undefined,
            componentId: componentIdParam,
            health: activeHealthFilter || undefined,
            sort: activeSort || undefined,
            page,
            pageSize: PAGE_SIZE,
          },
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load SBOM dependencies'))
      }
      return data
    },
  })

  const items = depsQuery.data?.items ?? []
  const totalCount = toNumber(depsQuery.data?.totalCount)
  const totalPages = Math.max(1, Math.ceil(totalCount / PAGE_SIZE))
  const healthSummary = healthEnabled && healthSummaryQuery.data?.enabled ? healthSummaryQuery.data : null

  const toggleHealthChip = (signal: HealthFilterValue) => {
    setHealthFilter((current) => (current === signal ? '' : signal))
    setPage(1)
  }

  return (
    <Card>
      <CardHeader data-tour="project.dependency-filters" className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <CardTitle>SBOM Dependencies</CardTitle>
            <CardDescription>
              {componentId
                ? 'Packages this component resolves, from the baseline scan.'
                : 'Full normalized package inventory from the project\'s baseline scan.'}
            </CardDescription>
          </div>
          <Badge variant="secondary">{totalCount} packages</Badge>
        </div>

        {!componentId && <ProjectScores projectId={projectId} showWorst />}

        {healthSummary && !componentId && (
          <div className="flex flex-wrap items-center gap-2 rounded-md border bg-muted/20 px-3 py-2 text-xs">
            {(
              [
                { key: 'deprecated', label: 'Deprecated', count: toNumber(healthSummary.deprecated) },
                { key: 'unlisted', label: 'Unlisted', count: toNumber(healthSummary.unlisted) },
                { key: 'abandoned', label: 'Abandoned', count: toNumber(healthSummary.abandoned) },
                { key: 'typosquat', label: 'Typosquat', count: toNumber(healthSummary.typosquat) },
              ] as const
            ).map((chip) => {
              const active = healthFilter === chip.key
              return (
                <Button
                  key={chip.key}
                  type="button"
                  size="sm"
                  variant={active ? 'default' : 'outline'}
                  disabled={chip.count === 0 && !active}
                  className="h-7 px-2.5 text-xs"
                  onClick={() => toggleHealthChip(chip.key)}
                >
                  {chip.label} {chip.count}
                </Button>
              )
            })}
            <span className="text-muted-foreground">
              {toNumber(healthSummary.notOnPublicRegistry)} not on public registry
            </span>
            {healthSummary.oldestCheckedAt && (
              <span className="text-muted-foreground">
                · checked as of {formatDateTime(healthSummary.oldestCheckedAt)}
              </span>
            )}
          </div>
        )}

        <form
          className="grid gap-2 sm:grid-cols-2 lg:grid-cols-6"
          onSubmit={(e) => {
            e.preventDefault()
            setSubmittedSearch(searchInput.trim())
            setSubmittedLicense(licenseInput.trim())
            setPage(1)
          }}
        >
          <div className="relative sm:col-span-2">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
            <Input
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              placeholder="Package name or version…"
              className="pl-8"
            />
          </div>

          <Input
            value={licenseInput}
            onChange={(e) => setLicenseInput(e.target.value)}
            placeholder="License (e.g., MIT, GPL)"
          />

          <Select
            aria-label="Filter by ecosystem"
            value={ecosystem}
            onChange={(e) => {
              setEcosystem(e.target.value)
              setPage(1)
            }}
          >
            <option value="">All ecosystems</option>
            <option value="nuget">nuget</option>
            <option value="npm">npm</option>
            <option value="pypi">pypi</option>
            <option value="maven">maven</option>
            <option value="go">go</option>
            <option value="cargo">cargo</option>
          </Select>

          <Select
            aria-label="Filter by dependency relation"
            value={relation}
            onChange={(e) => {
              setRelation(e.target.value as '' | 'direct' | 'transitive')
              setPage(1)
            }}
          >
            <option value="">Direct & Transitive</option>
            <option value="direct">Direct only</option>
            <option value="transitive">Transitive only</option>
          </Select>

          <ScopeFilterSelect
            value={scope}
            onChange={(value) => {
              setScope(value)
              setPage(1)
            }}
          />

          {!componentId && (
            <ComponentMultiSelect
              projectId={projectId}
              selectedIds={selectedComponentIds}
              onChange={(ids) => {
                setSelectedComponentIds(ids)
                setPage(1)
              }}
            />
          )}

          {healthEnabled && (
            <HealthFilterSelect
              value={healthFilter}
              onChange={(value) => {
                setHealthFilter(value)
                setPage(1)
              }}
            />
          )}

          {scoringEnabled && (
            <ScoreSortSelect
              value={sort}
              onChange={(value) => {
                setSort(value)
                setPage(1)
              }}
            />
          )}

          <div className="flex gap-2">
            <label className="flex h-9 flex-1 cursor-pointer items-center gap-1.5 rounded-md border border-input bg-background px-2.5 text-xs">
              <input
                type="checkbox"
                checked={vulnerableOnly}
                onChange={(e) => {
                  setVulnerableOnly(e.target.checked)
                  setPage(1)
                }}
                className="h-3.5 w-3.5 rounded border-input"
              />
              <span className="truncate font-medium">Vuln only</span>
            </label>
            <label className="flex h-9 flex-1 cursor-pointer items-center gap-1.5 rounded-md border border-input bg-background px-2.5 text-xs">
              <input
                type="checkbox"
                checked={excludedOnly}
                onChange={(e) => {
                  setExcludedOnly(e.target.checked)
                  setPage(1)
                }}
                className="h-3.5 w-3.5 rounded border-input"
              />
              <span className="truncate font-medium">Excluded</span>
            </label>
            <Button type="submit" variant="secondary">
              Apply
            </Button>
          </div>
        </form>
      </CardHeader>

      <CardContent data-tour="project.dependency-table">
        {depsQuery.isPending ? (
          <p className="py-10 text-center text-sm text-muted-foreground">Loading SBOM…</p>
        ) : depsQuery.isError ? (
          <div className="rounded-md border border-destructive/30 bg-destructive/5 p-4 text-sm text-destructive">
            {depsQuery.error instanceof Error ? depsQuery.error.message : 'Failed to load SBOM'}
          </div>
        ) : items.length === 0 ? (
          <p className="py-10 text-center text-sm text-muted-foreground">
            No dependencies match the selected filters.
          </p>
        ) : (
          <>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Package</TableHead>
                  <TableHead>Ecosystem</TableHead>
                  <TableHead>Relation</TableHead>
                  <TableHead>Scope</TableHead>
                  <TableHead>SPDX License</TableHead>
                  <TableHead>Integrity</TableHead>
                  {healthEnabled && <TableHead>Health</TableHead>}
                  {scoringEnabled && <TableHead>Scores</TableHead>}
                  <TableHead>Vulnerabilities</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {items.map((dep) => {
                  const openVulns = toNumber(dep.openVulnerabilityCount)
                  return (
                    <TableRow key={dep.packageId}>
                      <TableCell className="font-mono text-xs font-medium">
                        {dep.name}
                        <span className="text-muted-foreground">@{dep.version}</span>
                      </TableCell>
                      <TableCell>
                        <Badge variant="secondary" className="uppercase">
                          {dep.ecosystem}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <Badge variant={dep.isTransitive ? 'outline' : 'secondary'}>
                          {dep.isTransitive ? 'Transitive' : 'Direct'}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap items-center gap-1">
                          {dep.scope === 'Dev' || dep.scope === 'Test' || dep.isExcluded ? (
                            <ScopeBadges scope={dep.scope} isExcluded={dep.isExcluded} excludedBy={dep.excludedBy} />
                          ) : (
                            <span className="text-xs text-muted-foreground">Production</span>
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="font-mono text-xs">
                        {(() => {
                          const effectiveLicense = dep.effectiveLicense ?? dep.license
                          if (!effectiveLicense) {
                            return <span className="text-muted-foreground">—</span>
                          }
                          return (
                            <div className="flex flex-wrap items-center gap-1.5">
                              <ReferenceLinks id={effectiveLicense} license />
                              {dep.effectiveLicenseSource === 'registry' && (
                                <Badge
                                  variant="outline"
                                  className="font-sans text-[10px] font-normal text-muted-foreground"
                                  title="Filled from public package registry metadata by PackageHealthSync"
                                >
                                  from registry
                                </Badge>
                              )}
                            </div>
                          )
                        })()}
                      </TableCell>
                      <TableCell>
                        <HashList hashes={dep.hashes} />
                      </TableCell>
                      {healthEnabled && (
                        <TableCell>
                          <PackageHealthBadges health={dep.health} />
                        </TableCell>
                      )}
                      {scoringEnabled && (
                        <TableCell>
                          <PackageScores score={dep.score} />
                        </TableCell>
                      )}
                      <TableCell>
                        {openVulns > 0 && dep.maxSeverity ? (
                          <Badge
                            variant="outline"
                            className={`gap-1 ${severityBadgeClass(dep.maxSeverity)}`}
                          >
                            <ShieldAlert className="h-3 w-3" />
                            {openVulns} ({dep.maxSeverity})
                          </Badge>
                        ) : (
                          <span className="text-xs text-muted-foreground">Clean</span>
                        )}
                      </TableCell>
                    </TableRow>
                  )
                })}
              </TableBody>
            </Table>

            {totalPages > 1 && (
              <div className="mt-4 flex items-center justify-between border-t pt-4 text-xs text-muted-foreground">
                <span>
                  Page {page} of {totalPages} ({totalCount} total)
                </span>
                <div className="flex gap-2">
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={page <= 1}
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                  >
                    Previous
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={page >= totalPages}
                    onClick={() => setPage((p) => p + 1)}
                  >
                    Next
                  </Button>
                </div>
              </div>
            )}
          </>
        )}
      </CardContent>
    </Card>
  )
}
