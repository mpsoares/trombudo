import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Select } from '@/components/ui/select'

type FindingReachability = components['schemas']['FindingReachability']
type ReachabilityStatus = components['schemas']['ReachabilityStatus']

export const REACHABILITY_LABELS: Record<ReachabilityStatus, string> = {
  Reachable: 'Reachable',
  PackageReachable: 'Package reachable',
  Unknown: 'Reachability unknown',
  Unreachable: 'Unreachable',
}

// Unreachable is deliberately not green. It is a static guess that can be wrong, and it must never read as "safe".
const STYLES: Record<ReachabilityStatus, string> = {
  Reachable: 'border-red-300 bg-red-50 text-red-700',
  PackageReachable: 'border-amber-300 bg-amber-50 text-amber-800',
  Unknown: 'border-dashed border-slate-300 bg-background text-slate-600',
  Unreachable: 'border-slate-300 bg-slate-100 text-slate-700',
}

const MEANINGS: Record<ReachabilityStatus, string> = {
  Reachable: 'Static analysis found a path from first-party code to the vulnerable code.',
  PackageReachable: 'First-party code uses the package, but the vulnerable symbol could not be ruled in or out.',
  Unknown: 'Static analysis could not decide.',
  Unreachable: 'Static analysis found no path from first-party code to the vulnerable code.',
}

/** Values the API accepts for `reachability`. Several can be combined with commas. */
export const HIDE_UNREACHABLE = 'reachable,package-reachable,unknown,not-analysed'

export function ReachabilityFilterSelect({ value, onChange }: { value: string; onChange: (value: string) => void }) {
  return (
    <Select aria-label="Filter by reachability" value={value} onChange={(e) => onChange(e.target.value)}>
      <option value="">All reachability</option>
      <option value="reachable">Reachable</option>
      <option value="package-reachable">Package reachable</option>
      <option value="unknown">Reachability unknown</option>
      <option value="unreachable">Unreachable</option>
      <option value="not-analysed">Not analysed</option>
      <option value={HIDE_UNREACHABLE}>Hide unreachable</option>
    </Select>
  )
}

/** A finding the scan did not analyse shows nothing here, so rows stay quiet until the CLI sends verdicts. */
export function ReachabilityBadge({ reachability, isKev }: { reachability?: FindingReachability | null; isKev?: boolean }) {
  if (!reachability) return null
  const keepsAlerting = isKev && reachability.status === 'Unreachable'
  return (
    <Badge
      variant="outline"
      className={STYLES[reachability.status]}
      title={`${MEANINGS[reachability.status]}${keepsAlerting ? ' This is a CISA KEV finding, so it stays in SLA tracking and alerts regardless.' : ''}`}
    >
      {REACHABILITY_LABELS[reachability.status]}
    </Badge>
  )
}

export function ReachabilitySection({ reachability, isKev }: { reachability?: FindingReachability | null; isKev: boolean }) {
  return (
    <section className="space-y-2" aria-label="Reachability">
      <h3 className="font-semibold">Reachability</h3>
      {!reachability ? (
        <p className="text-muted-foreground">
          Not analysed. The latest scan did not include a reachability verdict, so nothing is known about whether this is used.
        </p>
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-2">
            <ReachabilityBadge reachability={reachability} isKev={isKev} />
            {reachability.level && <span className="text-xs text-muted-foreground">{reachability.level === 'Symbol' ? 'Checked down to the vulnerable symbol' : 'Checked at package level only'}</span>}
          </div>
          <p>{MEANINGS[reachability.status]}</p>
          {reachability.reason && <p className="text-muted-foreground">{reachability.reason}</p>}
          {reachability.symbols.length > 0 && (
            <div>
              <p className="text-xs text-muted-foreground">Vulnerable symbols considered</p>
              <p className="font-mono text-xs">{reachability.symbols.join(', ')}</p>
            </div>
          )}
          {reachability.evidence.length > 0 && (
            <div>
              <p className="text-xs text-muted-foreground">Call chain and evidence</p>
              <ul className="space-y-1">
                {reachability.evidence.map((line) => (
                  <li key={line} className="rounded border bg-muted/30 px-2 py-1 font-mono text-xs">{line}</li>
                ))}
              </ul>
            </div>
          )}
        </>
      )}
      <p className="text-xs text-muted-foreground">
        Static analysis can be incomplete. Reachability does not change severity, health score or alerts.
        {isKev ? ' KEV deadlines always apply.' : ' Only an explicit SLA rule can extend or exclude unreachable findings.'}
      </p>
    </section>
  )
}
