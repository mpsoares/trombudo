import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Flag, Layers, Search } from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { tierBadgeClass, tierLabel, toNumber } from '@/lib/format'
import { Link, useRouter } from '@/lib/router'
import { CampaignFormDialog, type CampaignDraft } from './CampaignFormDialog'
import { supportsCampaign } from './campaign-options'

type Item = components['schemas']['FragmentedPackageItem']
type Tier = components['schemas']['ProjectCriticalityTier']

const PAGE_SIZE = 25

interface Filters {
  search: string
  ecosystem: string
  team: string
  tier: '' | Tier
  minVersions: number
}

const NO_FILTERS: Filters = { search: '', ecosystem: '', team: '', tier: '', minVersions: 2 }

export function DependencySprawlPage() {
  const { canDecideAppSec } = useAuth()
  const { navigate } = useRouter()
  const [draft, setDraft] = useState<Filters>(NO_FILTERS)
  const [applied, setApplied] = useState<Filters>(NO_FILTERS)
  const [page, setPage] = useState(1)
  const [selected, setSelected] = useState<Item | null>(null)
  const [campaignDraft, setCampaignDraft] = useState<CampaignDraft | null>(null)

  const list = useQuery({
    queryKey: ['fragmentation', applied, page],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/dependencies/fragmentation', {
        params: {
          query: {
            search: applied.search || undefined,
            ecosystem: applied.ecosystem || undefined,
            team: applied.team || undefined,
            tier: applied.tier || undefined,
            minVersions: applied.minVersions,
            page,
            pageSize: PAGE_SIZE,
          },
        },
      })
      if (!data) throw new Error(extractErrorMessage(error, 'Could not load dependency sprawl.'))
      return data
    },
  })

  const total = toNumber(list.data?.total)
  const extra = toNumber(list.data?.extraVersions)
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE))
  const items = list.data?.items ?? []
  const filtered = JSON.stringify(applied) !== JSON.stringify(NO_FILTERS)

  return (
    <div className="space-y-5">
      <Card>
        <CardHeader className="space-y-4">
          <div>
            <CardTitle className="flex items-center gap-2"><Layers className="size-5" /> Version sprawl</CardTitle>
            <CardDescription>
              Packages that active projects use at more than one version. Start a campaign to bring them to one target.
            </CardDescription>
          </div>
          <form data-tour="sprawl.filters"
            className="grid gap-2 sm:grid-cols-2 lg:grid-cols-6"
            onSubmit={(event) => {
              event.preventDefault()
              setApplied({ ...draft, search: draft.search.trim(), team: draft.team.trim() })
              setPage(1)
            }}
          >
            <div className="relative sm:col-span-2">
              <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
              <Input aria-label="Package name" className="pl-8" placeholder="Package name…" value={draft.search}
                onChange={(e) => setDraft({ ...draft, search: e.target.value })} />
            </div>
            <Select aria-label="Ecosystem" value={draft.ecosystem} onChange={(e) => setDraft({ ...draft, ecosystem: e.target.value })}>
              <option value="">All ecosystems</option>
              <option value="nuget">nuget</option>
              <option value="npm">npm</option>
            </Select>
            <Input aria-label="Owner team" placeholder="Team (or Unassigned)" value={draft.team}
              onChange={(e) => setDraft({ ...draft, team: e.target.value })} />
            <Select aria-label="Criticality tier" value={draft.tier} onChange={(e) => setDraft({ ...draft, tier: e.target.value as '' | Tier })}>
              <option value="">All tiers</option>
              {(['Tier1', 'Tier2', 'Tier3', 'Experimental'] as Tier[]).map((tier) => (
                <option key={tier} value={tier}>{tierLabel(tier)}</option>
              ))}
            </Select>
            <Select aria-label="Minimum versions" value={draft.minVersions}
              onChange={(e) => setDraft({ ...draft, minVersions: Number(e.target.value) })}>
              {[2, 3, 5, 10].map((n) => <option key={n} value={n}>{n}+ versions</option>)}
            </Select>
            <div className="flex gap-2 sm:col-span-2 lg:col-span-6">
              <Button type="submit">Apply</Button>
              {filtered && (
                <Button type="button" variant="outline" onClick={() => { setDraft(NO_FILTERS); setApplied(NO_FILTERS); setPage(1) }}>
                  Clear
                </Button>
              )}
            </div>
          </form>
        </CardHeader>
        <CardContent className="space-y-4">
          <div data-tour="sprawl.totals" className="grid grid-cols-2 gap-4 sm:max-w-md">
            <div>
              <p className="text-2xl font-semibold tabular-nums">{list.data ? total.toLocaleString() : '—'}</p>
              <p className="text-sm text-muted-foreground">Fragmented packages</p>
            </div>
            <div>
              <p className="text-2xl font-semibold tabular-nums">{list.data ? extra.toLocaleString() : '—'}</p>
              <p className="text-sm text-muted-foreground">Extra versions in use</p>
            </div>
          </div>
          {list.isError && <p role="alert" className="text-sm text-destructive">{list.error.message}</p>}
          <Table data-tour="sprawl.table">
            <TableHeader>
              <TableRow>
                <TableHead>Package</TableHead>
                <TableHead className="text-right">Versions</TableHead>
                <TableHead className="text-right">Projects</TableHead>
                <TableHead>Newest in use</TableHead>
                <TableHead>Campaign</TableHead>
                <TableHead className="text-right"><span className="sr-only">Actions</span></TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {items.map((item) => (
                <TableRow key={`${item.ecosystem}:${item.name}`}>
                  <TableCell className="font-mono text-xs">
                    <Badge variant="outline" className="mr-2">{item.ecosystem}</Badge>
                    {item.name}
                  </TableCell>
                  <TableCell className="text-right tabular-nums">{toNumber(item.versionCount)}</TableCell>
                  <TableCell className="text-right tabular-nums">{toNumber(item.projectCount)}</TableCell>
                  <TableCell className="font-mono text-xs">{item.latestVersion ?? '—'}</TableCell>
                  <TableCell>
                    {item.activeCampaignId ? (
                      <Link className="text-xs text-primary underline" to={`/campaigns?campaign=${item.activeCampaignId}`}>
                        Target {item.activeCampaignTarget}
                      </Link>
                    ) : <span className="text-xs text-muted-foreground">None</span>}
                  </TableCell>
                  <TableCell className="text-right">
                    <Button size="sm" variant="outline" onClick={() => setSelected(item)}>Versions</Button>
                  </TableCell>
                </TableRow>
              ))}
              {list.isPending && (
                <TableRow>
                  <TableCell colSpan={6} className="py-8 text-center text-sm text-muted-foreground" role="status">
                    Comparing package versions across projects…
                  </TableCell>
                </TableRow>
              )}
              {list.isSuccess && items.length === 0 && (
                <TableRow>
                  <TableCell colSpan={6} className="py-8 text-center text-sm text-muted-foreground">
                    {filtered ? 'No packages match these filters.' : 'No package is used at more than one version.'}
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
          <div className="flex items-center justify-between text-sm">
            <span className="text-muted-foreground">Page {page} of {pages}</span>
            <div className="flex gap-2">
              <Button size="sm" variant="outline" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</Button>
              <Button size="sm" variant="outline" disabled={page >= pages} onClick={() => setPage(page + 1)}>Next</Button>
            </div>
          </div>
        </CardContent>
      </Card>

      {selected && (
        <VersionBreakdownDialog
          item={selected}
          canStart={canDecideAppSec}
          onClose={() => setSelected(null)}
          onStart={(latest) => {
            setCampaignDraft({ ecosystem: selected.ecosystem, packageName: selected.name, targetVersion: latest })
            setSelected(null)
          }}
        />
      )}
      <CampaignFormDialog
        open={!!campaignDraft}
        draft={campaignDraft ?? undefined}
        onClose={() => setCampaignDraft(null)}
        onSaved={(campaign) => navigate(`/campaigns?campaign=${campaign.id}`)}
      />
    </div>
  )
}

function VersionBreakdownDialog({ item, canStart, onClose, onStart }: {
  item: Item
  canStart: boolean
  onClose: () => void
  onStart: (latest: string) => void
}) {
  const detail = useQuery({
    queryKey: ['fragmentation', 'versions', item.ecosystem, item.name],
    staleTime: 0,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/dependencies/fragmentation/versions', {
        params: { query: { ecosystem: item.ecosystem, name: item.name } },
      })
      if (!data) throw new Error(extractErrorMessage(error, 'Could not load the version breakdown.'))
      return data
    },
  })
  const data = detail.data

  return (
    <Dialog open onClose={onClose} title={item.name} description={`${item.ecosystem} · who uses which version`}
      className="max-h-[90dvh] max-w-2xl overflow-y-auto">
      <div className="space-y-4 text-sm">
        {detail.isPending && <p className="text-muted-foreground">Loading versions…</p>}
        {detail.isError && <p role="alert" className="text-destructive">{detail.error.message}</p>}
        {data && (
          <>
            <ul className="space-y-3">
              {data.versions.map((usage) => (
                <li key={usage.version} className="rounded-md border p-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono font-semibold">{usage.version}</span>
                    {usage.isLatest && <Badge variant="secondary">Newest in use</Badge>}
                    <span className="text-xs text-muted-foreground">
                      {toNumber(usage.projectCount)} project{toNumber(usage.projectCount) === 1 ? '' : 's'}
                    </span>
                  </div>
                  <ul className="mt-2 flex flex-wrap gap-2">
                    {usage.projects.map((project) => (
                      <li key={project.projectId} className="flex items-center gap-1.5 rounded border px-2 py-1 text-xs">
                        <Link className="font-medium text-primary hover:underline" to={`/projects/${project.projectId}`}>
                          {project.projectSlug}
                        </Link>
                        <span className="text-muted-foreground">{project.ownerTeam || 'Unassigned'}</span>
                        <Badge variant="outline" className={tierBadgeClass(project.tier)}>{tierLabel(project.tier)}</Badge>
                        <span>{project.isTransitive ? 'Transitive' : 'Direct'}</span>
                      </li>
                    ))}
                  </ul>
                </li>
              ))}
            </ul>
            <div className="flex flex-wrap items-center justify-between gap-2">
              {item.activeCampaignId ? (
                <Link className="text-primary underline" to={`/campaigns?campaign=${item.activeCampaignId}`}>
                  View the active campaign (target {item.activeCampaignTarget})
                </Link>
              ) : !supportsCampaign(item.ecosystem) ? (
                <span className="text-xs text-muted-foreground">Campaigns are available for npm and NuGet packages only.</span>
              ) : canStart ? (
                <div className="space-y-1">
                  <Button onClick={() => onStart(data.latestVersion ?? '')}><Flag /> Start campaign</Button>
                  {!data.latestVersion && (
                    <p className="text-xs text-muted-foreground">No comparable version in use. Enter a target when starting the campaign.</p>
                  )}
                </div>
              ) : <span className="text-xs text-muted-foreground">Only an AppSec Auditor, Auditor or Admin starts campaigns.</span>}
              <Button variant="outline" onClick={onClose}>Close</Button>
            </div>
          </>
        )}
      </div>
    </Dialog>
  )
}
