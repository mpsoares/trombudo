import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { components } from '@/api/schema'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { tierLabel } from '@/lib/format'

type Tier = components['schemas']['ProjectCriticalityTier']
type View = components['schemas']['SlaPolicyView']
type Edit = components['schemas']['SlaRuleEdit']
type Row = components['schemas']['SlaRuleRow']
const tiers: Tier[] = ['Tier1', 'Tier2', 'Tier3', 'Experimental']
const endpoint = '/api/v1/sla-policies'

function editFor(row: Row, inherit = !row.local && !!row.inherited): Edit {
  const rule = inherit ? row.inherited : row.local ?? row.inherited
  return {
    condition: row.condition, inherit,
    remediationHours: rule?.remediationHours ?? null,
    warningBeforePercent: rule?.warningBeforePercent ?? 80,
    unreachable: rule?.unreachable ?? 'Default',
    unreachableHours: rule?.unreachableHours ?? null,
  }
}

export function SlaSettingsPage() {
  const { isAuditor } = useAuth()
  const cache = useQueryClient()
  const [scope, setScope] = useState('Tier2')
  const [projectId, setProjectId] = useState('')
  const [draft, setDraft] = useState<{ base: View; changes: Edit[] }>()
  const tier = tiers.find(t => t === scope)
  const project = scope === 'project'
  const projects = useQuery({
    queryKey: ['sla-projects'], enabled: project,
    queryFn: async () => {
      const result: components['schemas']['ProjectListItem'][] = []
      for (let page = 1; ; page++) {
        const { data, error } = await apiClient.GET('/api/v1/projects', { params: { query: { page, pageSize: 200 } } })
        if (!data) throw new Error(extractErrorMessage(error, 'Cannot load projects'))
        result.push(...data.items)
        if (!data.items.length || result.length >= Number(data.totalCount)) return result
      }
    },
  })
  const queryKey = ['sla-policies', scope, project ? projectId : null]
  const policy = useQuery({
    queryKey, enabled: !project || !!projectId,
    queryFn: async () => {
      const { data, error } = await apiClient.GET(endpoint, {
        params: { query: { tier, projectId: project ? projectId : undefined } },
      })
      if (!data) throw new Error(extractErrorMessage(error, 'Cannot load SLA policies'))
      return data
    },
  })
  const save = useMutation({
    mutationFn: async ({ base, changes }: NonNullable<typeof draft>) => {
      const { data, error } = await apiClient.PUT(endpoint, {
        body: { tier: base.tier, projectId: base.projectId, revision: base.revision, rules: changes },
      })
      if (!data) throw new Error(extractErrorMessage(error, 'Could not save SLA policies'))
      return data
    },
    onSuccess: data => {
      cache.setQueryData(queryKey, data)
      setDraft(undefined)
      void cache.invalidateQueries()
    },
  })
  const view = draft?.base ?? policy.data

  return (
    <Card>
      <CardHeader>
        <CardTitle>Remediation deadlines</CardTitle>
        <CardDescription>
          Project rules take precedence over tier rules, then organization defaults.
          KEV takes priority over severity. Changes apply to open findings from the time they were first seen.
          {!isAuditor && ' Only auditors and admins can edit these rules.'}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-5">
        <div className="flex flex-wrap gap-3">
          <Select aria-label="Policy scope" className="max-w-xs" disabled={!!draft} value={scope}
            onChange={e => { save.reset(); setScope(e.target.value) }}>
            <option value="org">Organization defaults</option>
            {tiers.map(t => <option key={t} value={t}>{tierLabel(t)}</option>)}
            <option value="project">Project override</option>
          </Select>
          {project && <Select aria-label="Project" className="max-w-sm" disabled={!!draft} value={projectId}
            onChange={e => { save.reset(); setProjectId(e.target.value) }}>
            <option value="">Select a project</option>
            {projects.data?.map(p => <option key={p.id} value={p.id}>{p.name} · {p.slug}</option>)}
          </Select>}
        </div>
        {project && projects.error && <p role="alert">{projects.error.message}</p>}
        {policy.isLoading && <p>Loading rules…</p>}
        {policy.error && <p role="alert">{policy.error.message}</p>}
        {view && <form className="space-y-4" onSubmit={e => { e.preventDefault(); if (draft) save.mutate(draft) }}>
          <p className="text-sm text-muted-foreground">
            Enter total hours (24 hours = 1 day). A warning at 80% means one fifth of the window remains.
            Unreachable findings follow the same deadline unless you choose an exception.
          </p>
          {tier && <p className="text-sm text-muted-foreground">
            Choose Inherit to use the organization default for that condition.
          </p>}
          <fieldset disabled={!isAuditor || save.isPending} className="min-w-0 divide-y rounded-lg border">
            {view.rules.map(row => {
              const change = draft?.changes.find(e => e.condition === row.condition)
              const edit = change ?? editFor(row)
              const unset = !row.local && !row.inherited && !change
              const update = (patch: Partial<Edit>) => {
                save.reset()
                const other = draft?.changes.filter(e => e.condition !== row.condition) ?? []
                setDraft({ base: view, changes: [...other, { ...edit, ...patch }] })
              }
              const kev = row.condition === 'Kev'
              const label = kev ? 'CISA KEV' : row.condition
              const origin = row.inherited?.tier ? tierLabel(row.inherited.tier) : 'organization'
              const off = edit.remediationHours == null
              return (
                <div key={label} className="grid items-start gap-3 p-4 text-sm sm:grid-cols-2 xl:grid-cols-[1.4fr_1.5fr_1fr_1fr_1.5fr]">
                  <div>
                    <p className="font-semibold">{label}</p>
                    <p className="break-all text-xs text-muted-foreground">
                      {edit.inherit ? 'From ' + origin : change ? 'Unsaved changes' : row.updatedBy ?? 'Unconfigured'}
                    </p>
                  </div>
                  <label>Rule
                    <Select aria-label={label + ' rule'} value={unset ? 'unset' : edit.inherit ? 'inherit' : off ? 'off' : 'custom'}
                      onChange={e => update(e.target.value === 'inherit' ? editFor(row, true)
                        : e.target.value === 'off' ? { inherit: false, remediationHours: null, unreachable: 'Default', unreachableHours: null }
                        : { inherit: false, remediationHours: edit.remediationHours ?? '' })}>
                      {unset && <option value="unset" disabled>Choose rule</option>}
                      {row.inherited && <option value="inherit">Inherit</option>}
                      <option value="custom">Set deadline</option>
                      {!kev && <option value="off">No SLA</option>}
                    </Select>
                  </label>
                  <label>Hours
                    <Input type="number" aria-label={label + ' hours'} required min={1} max={876000}
                      disabled={off || edit.inherit} value={edit.remediationHours ?? ''}
                      onChange={e => update({ remediationHours: e.target.value })} />
                  </label>
                  <label>Warn at %
                    <Input type="number" aria-label={label + ' warning'} required min={1} max={100}
                      disabled={off || edit.inherit} value={edit.warningBeforePercent}
                      onChange={e => update({ warningBeforePercent: e.target.value })} />
                  </label>
                  <div className="space-y-2">
                    <label>Unreachable
                      <Select aria-label={label + ' unreachable'} value={edit.unreachable} disabled={kev || off || edit.inherit}
                        onChange={e => update({ unreachable: e.target.value as Edit['unreachable'], unreachableHours: null })}>
                        <option value="Default">Same deadline</option>
                        {!kev && <option value="Extend">Extend</option>}
                        {!kev && <option value="Exclude">Exclude</option>}
                      </Select>
                    </label>
                    {edit.unreachable === 'Extend' && <label className="block">Total hours
                      <Input type="number" aria-label={label + ' extended hours'} disabled={edit.inherit}
                        min={Number(edit.remediationHours) + 1} max={876000} required value={edit.unreachableHours ?? ''}
                        onChange={e => update({ unreachableHours: e.target.value })} />
                    </label>}
                  </div>
                </div>
              )
            })}
          </fieldset>
          {isAuditor && <div className="flex flex-wrap items-center gap-3">
            <Button type="submit" disabled={!draft || save.isPending}>Save rules</Button>
            {draft && <Button type="button" variant="outline" disabled={save.isPending}
              onClick={() => { save.reset(); setDraft(undefined); void policy.refetch() }}>Discard and reload</Button>}
            {save.isSuccess && <span role="status" className="text-sm">Rules saved</span>}
            {save.error && <p role="alert" className="text-sm text-destructive">{save.error.message}</p>}
          </div>}
        </form>}
      </CardContent>
    </Card>
  )
}
