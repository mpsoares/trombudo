import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Flag, Pencil } from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { Select } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { formatDateOnly, tierBadgeClass, tierLabel, toNumber } from '@/lib/format'
import { Link, useRouter } from '@/lib/router'
import { cn } from '@/lib/utils'
import { CampaignFormDialog } from './CampaignFormDialog'
import { ProgressBar } from './ProgressBar'
import { campaignStatusAfterSave } from './campaign-options'

type Summary = components['schemas']['UpgradeCampaignSummary']
type ProjectStatus = components['schemas']['CampaignProjectStatus']
type StatusFilter = Summary['status'] | ''

const STATUS_CLASS: Record<ProjectStatus, string> = {
  Done: 'border-emerald-200 bg-emerald-50 text-emerald-700',
  Behind: 'border-amber-200 bg-amber-50 text-amber-800',
  Overdue: 'border-red-200 bg-red-50 text-red-700',
}

export function UpgradeCampaignsPage() {
  const { search } = useRouter()
  const focused = new URLSearchParams(search).get('campaign')
  const { canDecideAppSec } = useAuth()
  const [status, setStatus] = useState<StatusFilter>('')
  const [editing, setEditing] = useState<Summary | null>(null)
  const [creating, setCreating] = useState(false)

  const list = useQuery({
    queryKey: ['upgrade-campaigns', status],
    staleTime: 0,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/upgrade-campaigns', {
        params: { query: { status: status || undefined } },
      })
      if (!data) throw new Error(extractErrorMessage(error, 'Could not load upgrade campaigns.'))
      return data
    },
  })
  const campaigns = list.data ?? []

  return (
    <div className="space-y-5">
      <div data-tour="campaigns.actions" className="flex flex-wrap items-center justify-between gap-3">
        <p className="max-w-2xl text-sm text-muted-foreground">
          Each campaign moves one package to a target version. Completion is recalculated from the latest scan of every
          active project, so it moves as teams upgrade.
        </p>
        <div className="flex gap-2">
          <Select aria-label="Campaign status" className="w-36" value={status} onChange={(e) => setStatus(e.target.value as StatusFilter)}>
            <option value="">All campaigns</option>
            <option value="Active">Active</option>
            <option value="Closed">Closed</option>
          </Select>
          {canDecideAppSec && <Button onClick={() => setCreating(true)}><Flag /> New campaign</Button>}
        </div>
      </div>

      {list.isError && <p role="alert" className="text-sm text-destructive">{list.error.message}</p>}
      {list.isPending && <p className="text-sm text-muted-foreground">Loading campaigns…</p>}
      {!list.isPending && campaigns.length === 0 && !list.isError && (
        <Card>
          <CardContent className="space-y-2 py-10 text-center text-sm text-muted-foreground">
            {status ? (
              <>
                <p>No {status.toLowerCase()} campaigns.</p>
                <Button variant="outline" onClick={() => setStatus('')}>Show all campaigns</Button>
              </>
            ) : (
              <>
                <p>No upgrade campaigns yet.</p>
                <p>Find a package with many versions in <Link className="text-primary underline" to="/sprawl">Dependency Sprawl</Link> and start one.</p>
              </>
            )}
          </CardContent>
        </Card>
      )}
      {campaigns.map((campaign) => (
        <CampaignCard key={campaign.id} campaign={campaign} canManage={canDecideAppSec} initiallyOpen={campaign.id === focused}
          listUpdatedAt={list.dataUpdatedAt} onEdit={setEditing} />
      ))}

      <CampaignFormDialog open={creating || !!editing} campaign={editing ?? undefined}
        onSaved={(saved) => setStatus(campaignStatusAfterSave(status, saved.status))}
        onClose={() => { setCreating(false); setEditing(null) }} />
    </div>
  )
}

function CampaignCard({ campaign: summary, listUpdatedAt, canManage, initiallyOpen, onEdit }: {
  campaign: Summary
  listUpdatedAt: number
  canManage: boolean
  initiallyOpen: boolean
  onEdit: (campaign: Summary) => void
}) {
  const queryClient = useQueryClient()
  const [open, setOpen] = useState(initiallyOpen)
  const detail = useQuery({
    queryKey: ['upgrade-campaigns', 'detail', summary.id, summary.updatedAt, summary.doneCount, summary.projectCount],
    staleTime: 0,
    enabled: open,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/upgrade-campaigns/{id}', { params: { path: { id: summary.id } } })
      if (!data) throw new Error(extractErrorMessage(error, 'Could not load the campaign projects.'))
      return data
    },
  })

  // A scan can change project versions between the list and detail requests.
  // Show totals, teams and project rows from the same inventory snapshot.
  const snapshot = detail.isSuccess && !detail.isFetching && (open || detail.dataUpdatedAt >= listUpdatedAt)
    ? detail.data : undefined
  const campaign = snapshot?.campaign ?? summary
  const total = toNumber(campaign.projectCount)
  const done = toNumber(campaign.doneCount)
  const percent = campaign.completionPercent === null ? null : toNumber(campaign.completionPercent)
  const closed = campaign.status === 'Closed'

  const change = useMutation({
    mutationFn: async (action: 'close' | 'reopen') => {
      const path = action === 'close' ? '/api/v1/upgrade-campaigns/{id}/close' : '/api/v1/upgrade-campaigns/{id}/reopen'
      const { data, error } = await apiClient.POST(path, { params: { path: { id: campaign.id } } })
      if (!data) throw new Error(extractErrorMessage(error, `Could not ${action} the campaign.`))
    },
    onSettled: () => Promise.all([
      queryClient.invalidateQueries({ queryKey: ['upgrade-campaigns'] }),
      queryClient.invalidateQueries({ queryKey: ['fragmentation'] }),
    ]),
  })

  return (
    <Card data-tour="campaigns.card" className={cn(campaign.isOverdue && 'border-red-300')}>
      <CardContent className="space-y-4 pt-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="space-y-1">
            <h2 className="flex flex-wrap items-center gap-2 font-mono text-base font-semibold">
              <Badge variant="outline">{campaign.ecosystem}</Badge>
              {campaign.packageName}
              <span className="text-muted-foreground">→ {campaign.targetVersion}</span>
            </h2>
            <p className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
              <span>Due {formatDateOnly(campaign.dueDate)}</span>
              {closed && <Badge variant="secondary">Closed</Badge>}
              {campaign.isOverdue && <Badge className="border-red-200 bg-red-50 text-red-700" variant="outline">
                Overdue · {toNumber(campaign.overdueCount)} project{toNumber(campaign.overdueCount) === 1 ? '' : 's'} behind
              </Badge>}
              <span>Started by {campaign.createdBy}</span>
            </p>
            {campaign.notes && <p className="max-w-2xl text-sm [overflow-wrap:anywhere]">{campaign.notes}</p>}
          </div>
          {canManage && (
            <div className="flex gap-2">
              {!closed && <Button size="sm" variant="outline" disabled={change.isPending} onClick={() => onEdit(campaign)}><Pencil /> Edit</Button>}
              <Button size="sm" variant="outline" disabled={change.isPending}
                onClick={() => change.mutate(closed ? 'reopen' : 'close')}>
                {closed ? 'Reopen' : 'Close campaign'}
              </Button>
            </div>
          )}
        </div>
        {change.isError && <p role="alert" className="text-sm text-destructive">{change.error.message}</p>}

        <div className="space-y-1.5">
          <div className="flex items-baseline justify-between text-sm">
            <span className="font-semibold tabular-nums">{percent === null ? 'No projects use this package' : `${percent}% complete`}</span>
            {percent !== null && <span className="text-muted-foreground">{done} of {total} projects at the target</span>}
          </div>
          <ProgressBar percent={percent} label={`${campaign.packageName} completion`} />
        </div>

        {campaign.teams.length > 0 && (
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {campaign.teams.map((team) => (
              <div key={team.team} className="space-y-1 rounded-md border p-2.5">
                <div className="flex items-baseline justify-between gap-2 text-xs">
                  <span className="font-medium">{team.team}</span>
                  <span className="tabular-nums text-muted-foreground">{toNumber(team.done)}/{toNumber(team.total)} · {toNumber(team.completionPercent)}%</span>
                </div>
                <ProgressBar percent={toNumber(team.completionPercent)} label={`${team.team} completion`} className="h-1.5" />
              </div>
            ))}
          </div>
        )}

        <Button size="sm" variant="ghost" aria-expanded={open} onClick={() => setOpen(!open)}>
          {open ? 'Hide projects' : `Show ${total} project${total === 1 ? '' : 's'}`}
        </Button>
        {open && (
          <>
            {detail.isError && <p role="alert" className="text-sm text-destructive">{detail.error.message}</p>}
            {detail.isFetching && <p role="status" className="text-sm text-muted-foreground">Loading projects…</p>}
            {snapshot && (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Project</TableHead>
                    <TableHead>Team</TableHead>
                    <TableHead>Tier</TableHead>
                    <TableHead>Versions in use</TableHead>
                    <TableHead>Status</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {snapshot.projects.map((project) => (
                    <TableRow key={project.projectId}>
                      <TableCell>
                        <Link className="font-medium text-primary hover:underline" to={`/projects/${project.projectId}`}>{project.projectSlug}</Link>
                      </TableCell>
                      <TableCell>{project.ownerTeam || 'Unassigned'}</TableCell>
                      <TableCell><Badge variant="outline" className={tierBadgeClass(project.tier)}>{tierLabel(project.tier)}</Badge></TableCell>
                      <TableCell className="font-mono text-xs">
                        {project.versions.map((version, index) => (
                          <span key={version} className={cn(project.behindVersions.includes(version) && 'font-semibold text-amber-700')}>
                            {index > 0 && ', '}{version}
                          </span>
                        ))}
                        {toNumber(project.transitiveBehind) > 0 && toNumber(project.directBehind) === 0 && (
                          <span className="ml-2 font-sans text-muted-foreground">transitive only</span>
                        )}
                      </TableCell>
                      <TableCell><Badge variant="outline" className={STATUS_CLASS[project.status]}>{project.status}</Badge></TableCell>
                    </TableRow>
                  ))}
                  {snapshot.projects.length === 0 && (
                    <TableRow><TableCell colSpan={5} className="py-6 text-center text-sm text-muted-foreground">
                      No active project uses this package now.
                    </TableCell></TableRow>
                  )}
                </TableBody>
              </Table>
            )}
          </>
        )}
      </CardContent>
    </Card>
  )
}
