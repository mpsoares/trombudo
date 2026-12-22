import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { tierLabel } from '@/lib/format'

type Sla = components['schemas']['FindingSla']

export function SlaIndicator({ sla }: { sla?: Sla | null }) {
  if (!sla) return null
  if (sla.status === 'NotApplicable') return <span className="text-xs text-muted-foreground">No SLA</span>
  if (sla.status === 'Excluded') {
    return (
      <Badge variant="outline" className="border-slate-300 bg-slate-100 text-slate-700">
        Excluded from SLA
      </Badge>
    )
  }
  if (sla.status === 'Paused') return <Badge variant="outline">Paused</Badge>
  if (sla.status === 'FixedWithinSla') return <Badge variant="outline" className="text-emerald-700">Fixed within SLA</Badge>
  if (sla.status === 'FixedAfterSla') return <Badge variant="outline" className="text-red-700">Fixed after SLA</Badge>
  if (!sla.dueAt) return null
  const hours = Math.ceil(Math.abs(Date.parse(sla.dueAt) - Date.now()) / 3600000)
  const remaining = hours >= 48 ? `${Math.floor(hours / 24)}d` : `${hours}h`
  const overdue = sla.status === 'Breached'
  const warning = sla.status === 'AtRisk'
  return (
    <Badge variant="outline" title={new Date(sla.dueAt).toLocaleString()}
      className={overdue ? 'border-red-300 bg-red-50 text-red-700'
        : warning ? 'border-amber-300 bg-amber-50 text-amber-800' : 'text-muted-foreground'}>
      {overdue ? `Overdue by ${remaining}` : `${warning ? 'At risk · ' : ''}Due in ${remaining}`}
    </Badge>
  )
}

export function SlaDetails({ sla }: { sla?: Sla | null }) {
  const rule = sla?.applied?.rule
  if (!sla) return null
  const source = rule?.projectId ? 'Project override' : rule?.tier ? tierLabel(rule.tier) : 'Organization'
  const hours = sla?.applied?.hours
  return (
    <div className="col-span-2 space-y-1">
      <dt className="text-muted-foreground">Applied SLA policy</dt>
      {rule && <dd>{source} · {rule.condition === 'Kev' ? 'CISA KEV' : rule.condition}
        {hours != null && ` · ${hours}h`}
        {hours !== rule.remediationHours && (hours == null ? ' · Unreachable excluded' : ' · Unreachable extension')}
      </dd>}
      {sla.episodeOpenedAt && <dd>Episode opened · {new Date(sla.episodeOpenedAt).toLocaleString()}</dd>}
      {sla.startedAt && sla.startedAt !== sla.episodeOpenedAt && <dd>Clock restarted · {new Date(sla.startedAt).toLocaleString()}</dd>}
      {sla.resolvedAt && <dd>Resolved · {new Date(sla.resolvedAt).toLocaleString()}</dd>}
      <dd><SlaIndicator sla={sla} /></dd>
    </div>
  )
}
