import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { formatDateShort, suppressionStatusBadgeClass } from '@/lib/format'
import { reviewersOf } from '@/lib/roles'
import { Requester } from './Requester'

type Finding = Pick<components['schemas']['FindingListItem'], 'status' | 'suppression'>

/** A request is waiting for an answer, so asking again would only be refused. */
export function awaitsSuppressionReview({ suppression }: Finding): boolean {
  return suppression?.status === 'Pending' && !suppression.isExpired
}

function stateLabel(suppression: NonNullable<Finding['suppression']>): string {
  if (suppression.status === 'Rejected') return 'rejected'
  if (suppression.isExpired) return suppression.status === 'Pending' ? 'request expired' : 'expired'
  return suppression.status === 'Pending' ? 'pending' : 'approved'
}

/** Where the suppression of an open finding stands. A finding that is already suppressed says so in its own status. */
export function SuppressionStateBadge({ finding }: { finding: Finding }) {
  const { suppression } = finding
  if (!suppression || finding.status !== 'Open') return null
  return (
    <Badge variant="outline"
      className={suppressionStatusBadgeClass(suppression.status, suppression.isExpired && suppression.status !== 'Rejected')}>
      Suppression {stateLabel(suppression)}
    </Badge>
  )
}

/** The request, who decided it and why, for the person who asked. */
export function SuppressionSection({ finding }: { finding: Finding }) {
  const { suppression } = finding
  if (!suppression || finding.status === 'Resolved') return null
  const expiry = formatDateShort(suppression.expiresAt)
  const reviewed = suppression.reviewedBy
    ? ` by ${suppression.reviewedBy}${suppression.reviewedAt ? ` on ${formatDateShort(suppression.reviewedAt)}` : ''}`
    : ''
  return (
    <section className="space-y-1" aria-label="Suppression">
      <h3 className="font-semibold">Suppression {stateLabel(suppression)}</h3>
      {suppression.status === 'Pending' ? (
        <p>
          {suppression.isExpired
            ? `Nobody reviewed the request before its expiry date, ${expiry}. You can request it again.`
            : `Waiting for ${reviewersOf(suppression.targetType)} to review it. If approved, it lasts until ${expiry}.`}
        </p>
      ) : suppression.status === 'Rejected' ? (
        <p>Rejected{reviewed}.</p>
      ) : (
        <p>
          Approved{reviewed}. {suppression.isExpired ? `It expired on ${expiry}.` : `It lasts until ${expiry}.`}
          {!suppression.isExpired && finding.status === 'Open' &&
            ' The finding stays open here until the next scan of the project applies the rule.'}
        </p>
      )}
      {suppression.reviewComment && (
        <p className="whitespace-pre-wrap rounded-md border bg-muted/30 px-3 py-2">
          <span className="text-muted-foreground">Reviewer comment: </span>{suppression.reviewComment}
        </p>
      )}
      <p className="text-xs text-muted-foreground">
        Requested by <Requester request={suppression} className="font-normal" /> for <span className="font-mono">{suppression.targetValue}</span>{' '}
        in {suppression.projectId ? 'this project' : 'every project'}.
      </p>
    </section>
  )
}
