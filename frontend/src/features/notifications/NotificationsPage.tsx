import { useEffect, useState } from 'react'
import { BellRing, CalendarClock, Eye, Flame, Scale, ShieldAlert, Siren, Timer, TrendingUp, type LucideIcon } from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { useAuth } from '@/lib/auth-context'
import { formatDateTime, formatGrade, toNumber } from '@/lib/format'
import { Link } from '@/lib/router'
import { VendorBadge } from '@/features/projects/VendorBadge'
import { isUnread, useNotifications, useReadUntil } from './useNotifications'

type Notification = components['schemas']['NotificationItem']

const KINDS: Record<Notification['kind'], { icon: LucideIcon; one: (subject: string) => string; many: (count: number) => string }> = {
  SlaBreached: {
    icon: Timer,
    one: (s) => `${s} went past its SLA date`,
    many: (n) => `${n} findings went past their SLA date`,
  },
  SlaAtRisk: {
    icon: Timer,
    one: (s) => `${s} came close to its SLA date`,
    many: (n) => `${n} findings came close to their SLA date`,
  },
  NewCriticalFinding: {
    icon: Siren,
    one: (s) => `New critical or known exploited finding: ${s}`,
    many: (n) => `${n} new critical or known exploited findings`,
  },
  NewAdvisoryAlert: {
    icon: BellRing,
    one: (s) => `New vulnerability in a stored package: ${s}`,
    many: (n) => `${n} new vulnerabilities in stored packages`,
  },
  EpssSpike: {
    icon: TrendingUp,
    one: (s) => `${s} has a high chance of being exploited (EPSS)`,
    many: (n) => `${n} findings have a high chance of being exploited (EPSS)`,
  },
  KnownExploited: {
    icon: Flame,
    one: (s) => `${s} is known to be exploited (CISA KEV)`,
    many: (n) => `Vulnerabilities known to be exploited (CISA KEV): ${n}`,
  },
  SuppressionRequested: {
    icon: ShieldAlert,
    one: (s) => `Suppression request to review: ${s}`,
    many: (n) => `${n} suppression requests to review`,
  },
  SuppressionExpiringSoon: {
    icon: ShieldAlert,
    one: (s) => `The suppression of ${s} expires soon`,
    many: (n) => `${n} suppressions expire soon`,
  },
  CraDeadlineNear: {
    icon: Scale,
    one: (s) => `A legal deadline is near: ${s}`,
    many: (n) => `${n} legal deadlines are near`,
  },
  CraDeadlinePassed: {
    icon: Scale,
    one: (s) => `A legal deadline has passed: ${s}`,
    many: (n) => `${n} legal deadlines have passed`,
  },
  SystemAdvisoryMatched: {
    icon: Eye,
    one: (s) => `Watchlist match for ${s}`,
    many: (n) => `${n} watchlist advisories matched`,
  },
  WeeklyExecutiveDigest: { icon: CalendarClock, one: () => 'Executive digest', many: () => 'Executive digest' },
}

function target(item: Notification, canDecideAppSec: boolean): string {
  if (item.kind === 'WeeklyExecutiveDigest') return '/dashboard'
  if (item.kind === 'SystemAdvisoryMatched') return '/watchlist'
  if (item.caseId) return `/compliance?tab=cases&case=${item.caseId}`
  if (item.kind === 'SuppressionRequested' || item.kind === 'SuppressionExpiringSoon') return '/suppressions'
  if (item.kind === 'KnownExploited' && canDecideAppSec) return item.projectId ? `/compliance?project=${item.projectId}` : '/compliance'
  if (!item.projectId) return '/findings?isKev=true'
  return item.findingId ? `/findings?finding=${item.findingId}` : `/projects/${item.projectId}?tab=findings`
}

function DigestFigures({ digest }: { digest: NonNullable<Notification['digest']> }) {
  return (
    <p className="text-xs text-muted-foreground">
      Health {formatGrade(digest.healthGrade, digest.healthScore)} · {toNumber(digest.openTotal)} open (
      {toNumber(digest.openCritical)} critical, {toNumber(digest.openHigh)} high, {toNumber(digest.kevOpenCount)} KEV) ·{' '}
      {toNumber(digest.overdueSlaCount)} past SLA · {toNumber(digest.resolvedLast7Days)} resolved in 7 days ·{' '}
      suppressions to review: {toNumber(digest.pendingSuppressionsCount)} · stale projects: {toNumber(digest.staleProjectsCount)}
      {digest.topQuickWin && <> · Quick win: {digest.topQuickWin}</>}
    </p>
  )
}

export function NotificationsPage() {
  const query = useNotifications()
  const { canDecideAppSec } = useAuth()
  const [readUntil, setReadUntil] = useReadUntil()
  // What was unread on arrival stays marked as new while the page is open.
  const [readOnArrival] = useState(readUntil)
  const newest = query.data?.[0]?.occurredAt

  useEffect(() => {
    if (newest && isUnread(newest, readUntil)) setReadUntil(newest)
  }, [newest, readUntil, setReadUntil])

  return (
    <Card data-tour="notifications.list">
      <CardHeader>
        <CardTitle className="text-base">Notifications</CardTitle>
        <CardDescription>
          SLA dates, new risks, suppression reviews and digests from the last 30 days, at most 100. Some also go out
          by e-mail: new suppression requests to those who decide on them, and new exploited vulnerabilities and the legal
          deadlines of cases to the e-mail contacts. An Admin can add new vulnerabilities in stored packages.
        </CardDescription>
      </CardHeader>
      <CardContent>
        {query.isPending ? (
          <p role="status" className="text-sm text-muted-foreground">Loading notifications…</p>
        ) : query.isError ? (
          <p role="alert" className="text-sm text-destructive">{query.error.message}</p>
        ) : query.data.length === 0 ? (
          <p className="text-sm text-muted-foreground">Nothing happened in the last 30 days that needs your attention.</p>
        ) : (
          <ul className="divide-y">
            {query.data.map((item) => {
              const { icon: Icon, one, many } = KINDS[item.kind]
              const count = toNumber(item.count)
              return (
                <li key={item.id} className="flex items-start gap-3 py-3">
                  <Icon className="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground" />
                  <div className="min-w-0 flex-1 space-y-0.5 [overflow-wrap:anywhere]">
                    <Link to={target(item, canDecideAppSec)} className="text-sm font-medium hover:underline">
                      {item.kind === 'SystemAdvisoryMatched'
                        ? item.subject
                          ? `${count} watchlist ${count === 1 ? 'advisory' : 'advisories'} matched ${item.subject}`
                          : many(count)
                        : item.subject || item.digest
                          ? one(item.subject ?? '')
                          : many(count)}
                    </Link>
                    {item.digest && <DigestFigures digest={item.digest} />}
                    <p className="text-xs text-muted-foreground">
                      {item.kind === 'SystemAdvisoryMatched'
                        ? 'Product watchlist'
                        : item.caseId
                          ? 'Compliance'
                          : (item.projectName ?? 'All projects')}{' '}
                      · {formatDateTime(item.occurredAt)}
                    </p>
                    <VendorBadge project={{ origin: item.projectOrigin, vendorName: item.vendorName }} />
                  </div>
                  {isUnread(item.occurredAt, readOnArrival) && <Badge variant="secondary">New</Badge>}
                </li>
              )
            })}
          </ul>
        )}
      </CardContent>
    </Card>
  )
}
