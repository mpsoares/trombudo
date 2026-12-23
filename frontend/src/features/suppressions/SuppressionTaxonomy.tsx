import { useQuery } from '@tanstack/react-query'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Select } from '@/components/ui/select'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { cn } from '@/lib/utils'
import { toNumber } from '@/lib/format'

type SuppressionReasonType = components['schemas']['SuppressionReasonType']
type SuppressionResponse = components['schemas']['SuppressionResponse']
type SuppressionTaxonomyEntry = components['schemas']['SuppressionTaxonomyEntry']

/** Shown until the taxonomy endpoint answers, so the reason select is never empty. The kinds come from the server. */
const FALLBACK_REASONS: SuppressionReasonType[] = ['FalsePositive', 'NotExploitable', 'Mitigated', 'Temporary']

/** The portal reason ↔ Tromba CLI VEX kind table. The server owns it; this is only a cached read. */
export function useSuppressionTaxonomy() {
  return useQuery({
    queryKey: ['suppressions', 'taxonomy'],
    staleTime: Infinity,
    queryFn: async (): Promise<SuppressionTaxonomyEntry[]> => {
      const { data, error } = await apiClient.GET('/api/v1/suppressions/taxonomy')
      if (error || !data) throw new Error(extractErrorMessage(error, 'Failed to load the suppression taxonomy'))
      return data
    },
  })
}

export const UNMATCHED_NOTE =
  'No finding the portal currently holds matches this rule. The portal only sees the default-branch scan and one id per finding, ' +
  'so a rule written against another id for the same advisory (for example a GHSA alias) can look unmatched. ' +
  'An unmatched rule is not proof that it is safe to remove.'

export const GATE_NOTE =
  'The rule covers Critical or High findings, or findings on the CISA Known Exploited Vulnerabilities list, which a typical policy gate fails on.'

/** The reason a rule gives, with the VEX kind it syncs to the CLI as. */
export function VexKindChip({ vexKind }: { vexKind?: string | null }) {
  if (!vexKind) return null
  return (
    <Badge
      variant="outline"
      className="border-sky-200 bg-sky-50 px-1.5 py-0 font-mono text-[10px] font-medium text-sky-800"
      title="The Tromba CLI VEX kind this reason syncs as."
    >
      {vexKind}
    </Badge>
  )
}

function plural(n: number, word: string) {
  return `${n} ${word}${n === 1 ? '' : 's'}`
}

/**
 * What the portal worked out about a rule: expired, matching nothing, or overriding the policy gate. Nothing here changes how
 * findings are scored, tracked or alerted on; it is information for the person reading the register.
 */
export function RuleStatusChips({ suppression, className }: { suppression: SuppressionResponse; className?: string }) {
  const evaluation = suppression.evaluation
  if (!evaluation || evaluation.match === 'NotEvaluated') return null

  const matched = toNumber(evaluation.matchedFindings)
  const gate = toNumber(evaluation.gateFindings)
  const pending = suppression.status === 'Pending'
  const chips: React.ReactNode[] = []

  if (evaluation.isExpired) {
    // An approved rule past its date already shows an Expired status badge, so only add what the badge cannot say.
    if (suppression.status !== 'Approved' || matched > 0) chips.push(
      <Badge key="expired" variant="outline" className="border-border bg-muted px-1.5 py-0 text-[10px] text-muted-foreground"
        title="Past its expiry date, so it no longer suppresses anything.">
        {matched > 0 ? `Expired · no longer covers ${plural(matched, 'finding')}` : 'Expired'}
      </Badge>,
    )
  } else if (evaluation.match === 'Unmatched') {
    chips.push(
      <Badge key="unmatched" variant="outline" className="border-amber-200 bg-amber-50 px-1.5 py-0 text-[10px] text-amber-800"
        title={UNMATCHED_NOTE}>
        Unmatched
      </Badge>,
    )
  } else {
    chips.push(
      <Badge key="matched" variant="outline" className="px-1.5 py-0 text-[10px] font-normal text-muted-foreground"
        title="Findings the portal currently holds that this rule covers.">
        Covers {plural(matched, 'finding')}
      </Badge>,
    )
  }

  if (evaluation.overridesPolicyGate) {
    chips.push(
      <Badge key="gate" variant="outline" className="border-red-200 bg-red-50 px-1.5 py-0 text-[10px] text-red-800"
        title={`${GATE_NOTE}${pending ? ' It only takes effect once approved.' : ''}`}>
        {pending ? 'Would override policy gate' : 'Overrides policy gate'} · {gate}
      </Badge>,
    )
  }

  return <div className={cn('flex flex-wrap items-center gap-1', className)}>{chips}</div>
}

/**
 * Reason select that names the VEX kind each reason syncs as, with what it asserts. Same four values as before, so what is
 * saved does not change. Nothing is preselected for a new rule: the reason is a claim the person has to make.
 */
export function ReasonSelect({
  id,
  value,
  onChange,
}: {
  id: string
  value: SuppressionReasonType | ''
  onChange: (reason: SuppressionReasonType) => void
}) {
  const taxonomy = useSuppressionTaxonomy()
  const entries = taxonomy.data
  const selected = entries?.find((e) => e.reasonType === value)

  return (
    <div className="space-y-1">
      <Select id={id} required value={value} onChange={(e) => onChange(e.target.value as SuppressionReasonType)}>
        <option value="" disabled>
          Choose a reason…
        </option>
        {entries
          ? entries.map((e) => (
              <option key={e.reasonType} value={e.reasonType}>
                {e.reasonType} — {e.vexKind}
              </option>
            ))
          : FALLBACK_REASONS.map((reason) => (
              <option key={reason} value={reason}>
                {reason}
              </option>
            ))}
      </Select>
      {selected && (
        <p className="text-[11px] text-muted-foreground">
          Syncs to the Tromba CLI as <span className="font-mono">{selected.vexKind}</span>: {selected.meaning}
        </p>
      )}
    </div>
  )
}
