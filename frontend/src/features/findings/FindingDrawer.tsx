import { SlaDetails } from '@/features/sla/SlaIndicator'
import { Link } from '@/lib/router'
import { useEffect, useRef } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ExternalLink, ShieldOff, Ticket, X } from 'lucide-react'
import type { components } from '@/api/schema'
import { ReferenceLinks } from '@/components/ReferenceLinks'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { formatDateShort, formatEpss, severityBadgeClass } from '@/lib/format'
import { referenceLinks } from '@/lib/reference-links'
import { ReachabilitySection } from './Reachability'
import { ScopeBadges, UnconfirmedBadge, scopeLabel } from '@/features/assessment/Assessment'

type Finding = components['schemas']['FindingListItem']

export function FindingDrawer({ finding, onClose, onTicket, onSuppress, ticketPending }: {
  finding: Finding
  onClose: () => void
  onTicket: () => void
  onSuppress: () => void
  ticketPending: boolean
}) {
  const panel = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const element = panel.current!
    element.showModal()
    return () => element.close()
  }, [])

  const id = finding.externalId
  const license = finding.type === 'License'
  const supported = !license && referenceLinks(id, false).length > 0
  const query = useQuery<components['schemas']['AdvisoryDetails']>({
    queryKey: ['advisory', id],
    enabled: supported,
    staleTime: query => query.state.data?.unavailableSources.length ? 0 : 15 * 60 * 1000,
    retry: false,
    queryFn: async ({ signal }) => {
      const { data, error } = await apiClient.GET('/api/v1/advisories/{externalId}', {
        params: { path: { externalId: id } }, signal,
      })
      if (!data) throw new Error(extractErrorMessage(error, 'Advisory details unavailable'))
      return data
    },
  })
  const info = supported ? query.data : undefined
  const open = finding.status === 'Open'
  const overdue = finding.sla?.status === 'Breached'
  return (
    <dialog
      ref={panel}
      aria-labelledby="finding-title"
      onCancel={onClose}
      onClick={e => { if (e.target === e.currentTarget) onClose() }}
      className="fixed inset-y-0 left-auto right-0 m-0 h-dvh max-h-dvh w-full max-w-xl bg-card text-card-foreground shadow-2xl backdrop:bg-slate-950/40"
    >
      <div className="flex h-full flex-col">
        <header className="flex items-start justify-between gap-3 border-b p-5">
          <div className="min-w-0 space-y-2">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <Badge variant="outline" className={severityBadgeClass(finding.severity)}>{finding.severity}</Badge>
              {finding.isKev && <Badge variant="destructive">CISA KEV</Badge>}
              {finding.type} · {finding.status}
              <ScopeBadges scope={finding.scope} isExcluded={finding.isExcluded} />
              <UnconfirmedBadge isUnconfirmed={finding.isUnconfirmed} />
            </div>
            <h2 id="finding-title" className="break-words font-mono text-lg font-semibold">
              <ReferenceLinks id={id} license={license} />
            </h2>
            <p className="break-words font-mono text-sm">{finding.ecosystem}:{finding.packageName}@{finding.packageVersion}</p>
          </div>
          <Button size="icon" variant="ghost" aria-label="Close finding details" onClick={onClose}><X /></Button>
        </header>
        <div className="min-h-0 flex-1 space-y-5 overflow-y-auto p-5 text-sm [overflow-wrap:anywhere]">
          <dl className="grid grid-cols-2 gap-3 rounded-lg border bg-muted/30 p-4">
            <div><dt className="text-muted-foreground">First seen</dt><dd>{formatDateShort(finding.firstSeenAt)}</dd></div>
            <div><dt className="text-muted-foreground">SLA due</dt>
              <dd className={overdue ? 'font-semibold text-red-700' : ''}>
                {finding.sla?.status === 'Paused' ? 'Paused' : finding.slaDueAt ? new Date(finding.slaDueAt).toLocaleString() : '—'}
              </dd>
            </div>
            <SlaDetails sla={finding.sla} />
            {!license && <>
              <div><dt className="text-muted-foreground">EPSS</dt><dd>{formatEpss(finding.epssScore)}</dd></div>
              <div><dt className="text-muted-foreground">CVSS score</dt><dd>{info?.cvssScore ?? '—'}</dd></div>
            </>}
          </dl>
          {!license && <ReachabilitySection reachability={finding.reachability} isKev={finding.isKev} />}
          {(finding.scope === 'Dev' || finding.scope === 'Test' || finding.isExcluded || finding.isUnconfirmed) && (
            <section className="space-y-1" aria-label="Where this package is used">
              <h3 className="font-semibold">Where it is used</h3>
              {(finding.scope === 'Dev' || finding.scope === 'Test') && (
                <p>
                  {scopeLabel(finding.scope)} dependency: it is used to {finding.scope === 'Dev' ? 'build or develop' : 'run tests for'} the project and does not ship.
                  This is information only. The finding still counts toward the health score, SLA and alerts.
                </p>
              )}
              {finding.isExcluded && (
                <p>The Tromba CLI excluded this package from its own checks. The portal still checks it for new vulnerabilities.</p>
              )}
              {finding.isUnconfirmed && (
                <p>
                  The latest assessment was partial, failed or a filtered view and did not list this finding, so it is kept open
                  until a complete assessment confirms it is fixed.
                </p>
              )}
            </section>
          )}
          <section className="space-y-1">
            <h3 className="font-semibold">{license ? 'License review' : 'Remediation'}</h3>
            <p>{license ? 'Review the declared license and the applicable project policy.'
              : finding.fixedVersion
                ? `First reported fix: ${finding.fixedVersion}. Review compatibility and feed availability, then rebuild and rescan.`
                : 'No fix version was reported. Review vendor guidance and available mitigations.'}</p>
          </section>
          {supported && /^(CVE|GHSA)-/i.test(id) && (
            <Link className="inline-block text-primary underline underline-offset-2"
              to={`/war-room?q=${encodeURIComponent(id)}`} onClick={onClose}>
              Check impact across all projects
            </Link>
          )}
          {!supported && !license && <p>No public lookup available for this identifier.</p>}
          {supported && query.isPending && <p role="status">Looking up the advisory…</p>}
          {supported && query.isError && <div role="alert">
            <p>{query.error.message}</p>
            <Button className="mt-2" size="sm" variant="outline" onClick={() => query.refetch()}>Retry lookup</Button>
          </div>}
          {info && <>
            <section className="space-y-2">
              <h3 className="font-semibold">{info.summary || 'Advisory details'}</h3>
              <p className="text-xs text-muted-foreground">
                {info.sources.join(' · ')} · Published {formatDateShort(info.publishedAt)} · Updated {formatDateShort(info.modifiedAt)}
              </p>
              {info.unavailableSources.length > 0 && <p role="status">Unavailable: {info.unavailableSources.join(', ')}</p>}
              {info.cvssVector && <p className="font-mono text-xs">{info.cvssVector}</p>}
              {info.cwes.length > 0 && <p>{info.cwes.join(' · ')}</p>}
              {info.aliases.map(alias => <div key={alias}><ReferenceLinks id={alias} /></div>)}
              <p className="whitespace-pre-wrap leading-relaxed">{info.description}</p>
            </section>
            {info.references.length > 0 && <section className="space-y-2">
              <h3 className="font-semibold">References</h3>
              {info.references.map(url => (
                <a className="block text-primary underline underline-offset-2" key={url} href={url}
                  target="_blank" rel="noopener noreferrer">{url} <ExternalLink className="inline size-3" /></a>
              ))}
            </section>}
          </>}
        </div>
        {open && <footer className="flex flex-wrap items-center gap-2 border-t p-4">
          {finding.workItemId ? <span>Ticket #{finding.workItemId}</span> :
            <Button disabled={ticketPending} onClick={onTicket}><Ticket /> Create work item</Button>}
          <Button variant="outline" onClick={onSuppress}><ShieldOff /> Request suppression</Button>
        </footer>}
      </div>
    </dialog>
  )
}
