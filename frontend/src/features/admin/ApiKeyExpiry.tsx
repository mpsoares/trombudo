import { Badge } from '@/components/ui/badge'
import { Select } from '@/components/ui/select'
import { formatDateTime } from '@/lib/format'

const DAY_MS = 24 * 60 * 60 * 1000
const WARN_DAYS = 14

/** Days a new key is valid for, as a select value. An empty value means that it never expires. */
export const DEFAULT_KEY_DAYS = '90'

export function keyExpiresAt(days: string): string | null {
  return days ? new Date(Date.now() + Number(days) * DAY_MS).toISOString() : null
}

export function KeyLifetimeSelect({ id, value, onChange, className }: {
  id: string
  value: string
  onChange: (days: string) => void
  className?: string
}) {
  return (
    <Select id={id} aria-label="Key lifetime" className={className} value={value} onChange={(e) => onChange(e.target.value)}>
      <option value="30">Expires in 30 days</option>
      <option value="90">Expires in 90 days</option>
      <option value="365">Expires in 1 year</option>
      <option value="">Never expires</option>
    </Select>
  )
}

/** When a key stops working, with a warning for active keys that never do or are about to. */
export function KeyExpiry({ expiresAt, isActive }: { expiresAt: string | null; isActive: boolean }) {
  const warning = 'border-amber-200 bg-amber-50 text-amber-800'
  if (!expiresAt) {
    return isActive ? (
      <Badge variant="outline" className={warning} title="A leaked key without an expiry keeps working until someone revokes it.">
        Never expires
      </Badge>
    ) : (
      <>Never</>
    )
  }
  const daysLeft = Math.ceil((new Date(expiresAt).getTime() - Date.now()) / DAY_MS)
  return (
    <span className="inline-flex flex-wrap items-center gap-1.5">
      {formatDateTime(expiresAt)}
      {isActive && daysLeft <= WARN_DAYS && (
        <Badge variant="outline" className={warning} title="Pipelines that use this key get 401 once it expires. Rotate it or create a replacement first.">
          {daysLeft <= 1 ? 'Last day' : `${daysLeft} days left`}
        </Badge>
      )}
    </span>
  )
}
