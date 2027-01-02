import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ArrowRight, GitBranch, PackageSearch, Search } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import {
  HealthFilterSelect,
  PackageHealthBadges,
  usePackageHealthSettings,
  type HealthFilterValue,
} from '@/features/packages/PackageHealthBadges'
import {
  PackageScores,
  ScoreSortSelect,
  usePackageScoreSettings,
  type ScoreSort,
} from '@/features/packages/PackageScores'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { formatDateTime, toNumber } from '@/lib/format'
import { Link } from '@/lib/router'

const PAGE_SIZE = 25

export function PackageSearchPage() {
  const [nameInput, setNameInput] = useState('')
  const [versionInput, setVersionInput] = useState('')
  const [ecosystemInput, setEcosystemInput] = useState('')
  const [healthInput, setHealthInput] = useState<HealthFilterValue>('')
  const [sortInput, setSortInput] = useState<ScoreSort>('')
  const [includeUnused, setIncludeUnused] = useState(false)

  const healthSettingsQuery = usePackageHealthSettings()
  const healthEnabled = healthSettingsQuery.data?.enabled === true
  const activeHealthInput: HealthFilterValue = healthEnabled ? healthInput : ''

  const scoringEnabled = usePackageScoreSettings().data?.enabled === true
  const activeSortInput: ScoreSort = scoringEnabled ? sortInput : ''

  const [submitted, setSubmitted] = useState<{
    name: string
    version: string
    ecosystem: string
    health: HealthFilterValue
    sort: ScoreSort
    includeUnused: boolean
  } | null>(null)
  const [page, setPage] = useState(1)

  const canSubmit = nameInput.trim().length > 0 || activeHealthInput.length > 0 || activeSortInput.length > 0
  const effectiveSubmittedHealth: HealthFilterValue = healthEnabled && submitted ? submitted.health : ''
  const effectiveSubmittedSort: ScoreSort = scoringEnabled && submitted ? submitted.sort : ''

  const searchQuery = useQuery({
    queryKey: ['packages', 'search', submitted, effectiveSubmittedHealth, effectiveSubmittedSort, page, PAGE_SIZE],
    enabled: Boolean(
      submitted && (submitted.name.trim().length > 0 || effectiveSubmittedHealth.length > 0 || effectiveSubmittedSort.length > 0),
    ),
    queryFn: async () => {
      const hasName = submitted!.name.trim().length > 0
      const { data, error } = await apiClient.GET('/api/v1/packages/search', {
        params: {
          query: {
            name: hasName ? submitted!.name : undefined,
            version: submitted!.version || undefined,
            ecosystem: submitted!.ecosystem || undefined,
            health: effectiveSubmittedHealth || undefined,
            sort: effectiveSubmittedSort || undefined,
            includeUnused: hasName ? submitted!.includeUnused : false,
            page,
            pageSize: PAGE_SIZE,
          },
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to search packages'))
      }
      return data
    },
  })

  const items = searchQuery.data?.items ?? []
  const totalCount = toNumber(searchQuery.data?.totalCount)
  const totalPages = Math.max(1, Math.ceil(totalCount / PAGE_SIZE))

  return (
    <div className="space-y-6">
      <Card data-tour="packages.search">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <PackageSearch className="h-5 w-5 text-primary" />
            Which projects use package X@Y?
          </CardTitle>
          <CardDescription>
            Search across all default-branch project SBOMs by package name, optional version, and
            ecosystem.
          </CardDescription>
        </CardHeader>

        <CardContent>
          <form
            className="grid gap-3 sm:grid-cols-2 lg:grid-cols-12"
            onSubmit={(e) => {
              e.preventDefault()
              const trimmed = nameInput.trim()
              if (!trimmed && !activeHealthInput && !activeSortInput) return
              setSubmitted({
                name: trimmed,
                version: versionInput.trim(),
                ecosystem: ecosystemInput.trim(),
                health: activeHealthInput,
                sort: activeSortInput,
                includeUnused,
              })
              setPage(1)
            }}
          >
            <div className={healthEnabled ? 'relative sm:col-span-2 lg:col-span-3' : 'relative sm:col-span-2 lg:col-span-4'}>
              <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
              <Input
                required={!activeHealthInput && !activeSortInput}
                value={nameInput}
                onChange={(e) => setNameInput(e.target.value)}
                placeholder={
                  healthEnabled || scoringEnabled
                    ? 'Package name (optional with a filter or order)'
                    : 'Package name (e.g., lodash, Newtonsoft.Json)'
                }
                className="pl-8"
              />
            </div>

            <div className="lg:col-span-2">
              <Input
                value={versionInput}
                onChange={(e) => setVersionInput(e.target.value)}
                placeholder="Version (optional)"
              />
            </div>

            <div className="lg:col-span-2">
              <Select
                aria-label="Filter by ecosystem"
                value={ecosystemInput}
                onChange={(e) => setEcosystemInput(e.target.value)}
              >
                <option value="">All ecosystems</option>
                <option value="nuget">nuget</option>
                <option value="npm">npm</option>
                <option value="pypi">pypi</option>
                <option value="maven">maven</option>
                <option value="go">go</option>
                <option value="cargo">cargo</option>
              </Select>
            </div>

            {healthEnabled && (
              <div className="lg:col-span-2">
                <HealthFilterSelect
                  value={healthInput}
                  onChange={(value) => setHealthInput(value)}
                />
              </div>
            )}

            {scoringEnabled && (
              <div className="lg:col-span-2">
                <ScoreSortSelect value={sortInput} onChange={setSortInput} />
              </div>
            )}

            <label className="flex h-9 cursor-pointer items-center gap-2 rounded-md border border-input bg-background px-3 text-xs lg:col-span-2">
              <input
                type="checkbox"
                checked={includeUnused}
                disabled={!nameInput.trim() && Boolean(activeHealthInput || activeSortInput)}
                onChange={(e) => setIncludeUnused(e.target.checked)}
                className="h-4 w-4 rounded border-input"
              />
              <span className="truncate font-medium">Include unused</span>
            </label>

            <div className={healthEnabled ? 'lg:col-span-1' : 'lg:col-span-2'}>
              <Button type="submit" className="w-full" disabled={!canSubmit}>
                Search
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>

      {!submitted ? (
        <Card>
          <CardContent className="flex flex-col items-center justify-center gap-2 py-14 text-center">
            <PackageSearch className="h-10 w-10 text-muted-foreground/50" />
            <p className="text-sm font-medium">Enter a package name to trace blast radius</p>
            <p className="max-w-md text-xs text-muted-foreground">
              Instantly identify every repository currently referencing a vulnerable or restricted
              package version, including whether it is direct or transitive.
            </p>
          </CardContent>
        </Card>
      ) : searchQuery.isPending ? (
        <Card>
          <CardContent className="py-12 text-center text-sm text-muted-foreground">
            Searching package catalog…
          </CardContent>
        </Card>
      ) : searchQuery.isError ? (
        <div className="rounded-md border border-destructive/30 bg-destructive/5 p-4 text-sm text-destructive">
          {searchQuery.error instanceof Error ? searchQuery.error.message : 'Package search failed'}
        </div>
      ) : items.length === 0 ? (
        <Card>
          <CardContent className="py-12 text-center text-sm text-muted-foreground">
            No matching packages found
            {submitted.name ? (
              <>
                {' '}
                for <code className="rounded bg-muted px-1.5 py-0.5 font-mono">{submitted.name}</code>
                {submitted.version ? `@${submitted.version}` : ''}
              </>
            ) : (
              <> for the selected filters</>
            )}
            .
          </CardContent>
        </Card>
      ) : (
        <div data-tour="packages.results" className="space-y-4">
          <div className="flex items-center justify-between text-xs text-muted-foreground">
            <span>
              Found <strong className="text-foreground">{totalCount}</strong> matching package
              version{totalCount === 1 ? '' : 's'}
            </span>
          </div>

          {items.map((pkg) => (
            <Card key={pkg.packageId}>
              <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 pb-3">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant="secondary" className="uppercase">
                    {pkg.ecosystem}
                  </Badge>
                  <CardTitle className="font-mono text-base">
                    {pkg.name}@{pkg.version}
                  </CardTitle>
                  {healthEnabled && <PackageHealthBadges health={pkg.health} />}
                  {scoringEnabled && <PackageScores score={pkg.score} />}
                </div>
                <Badge variant={pkg.projects.length > 0 ? 'default' : 'outline'}>
                  {pkg.projects.length} project{pkg.projects.length === 1 ? '' : 's'}
                </Badge>
              </CardHeader>

              <CardContent>
                {pkg.projects.length === 0 ? (
                  <p className="text-xs text-muted-foreground">
                    Present in catalog history, not currently used in any project&apos;s default
                    branch.
                  </p>
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Project</TableHead>
                        <TableHead>Default Branch</TableHead>
                        <TableHead>Dependency Type</TableHead>
                        {healthEnabled && <TableHead>Health</TableHead>}
                        <TableHead>Last Scan</TableHead>
                        <TableHead className="text-right">View</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {pkg.projects.map((proj) => (
                        <TableRow key={proj.projectId}>
                          <TableCell>
                            <div className="space-y-0.5">
                              <Link
                                to={`/projects/${proj.projectId}`}
                                className="font-medium hover:underline"
                              >
                                {proj.projectName}
                              </Link>
                              <p className="font-mono text-xs text-muted-foreground">
                                {proj.projectSlug}
                              </p>
                            </div>
                          </TableCell>
                          <TableCell className="font-mono text-xs">
                            <span className="inline-flex items-center gap-1">
                              <GitBranch className="h-3 w-3 text-muted-foreground" />
                              {proj.defaultBranch}
                            </span>
                          </TableCell>
                          <TableCell>
                            <Badge variant={proj.isTransitive ? 'outline' : 'secondary'}>
                              {proj.isTransitive ? 'Transitive' : 'Direct'}
                            </Badge>
                          </TableCell>
                          {healthEnabled && (
                            <TableCell>
                              <PackageHealthBadges health={pkg.health} />
                            </TableCell>
                          )}
                          <TableCell className="text-xs text-muted-foreground">
                            {formatDateTime(proj.lastScanAt)}
                          </TableCell>
                          <TableCell className="text-right">
                            <Link
                              to={`/projects/${proj.projectId}`}
                              className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
                            >
                              Open
                              <ArrowRight className="h-3.5 w-3.5" />
                            </Link>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
              </CardContent>
            </Card>
          ))}

          {totalPages > 1 && (
            <div className="flex items-center justify-between text-xs text-muted-foreground">
              <span>
                Page {page} of {totalPages}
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
        </div>
      )}
    </div>
  )
}
