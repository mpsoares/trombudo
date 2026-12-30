import { SlaDetails } from '@/features/sla/SlaIndicator'
import { Link } from '@/lib/router'
import { useLayoutEffect, useRef } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ExternalLink, ShieldOff, Ticket, X } from 'lucide-react'
import type { components } from '@/api/schema'
import { CopyLinkButton } from '@/components/CopyLinkButton'
import { ReferenceLinks } from '@/components/ReferenceLinks'
import { Markdown } from '@/components/Markdown'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { formatDateShort, formatDateTime, formatEpss, severityBadgeClass, tierLabel, toNumber } from '@/lib/format'
import { nvdNotice, referenceLinks } from '@/lib/reference-links'
import { ReachabilitySection } from './Reachability'
import { TicketLink } from './TicketLink'
import { ScopeBadges, UnconfirmedBadge, scopeLabel } from '@/features/assessment/Assessment'
import { useProject } from '@/features/projects/useProject'
import { ComponentClassificationBadge } from '@/features/projects/ComponentPrimitives'
import { awaitsSuppressionReview, SuppressionSection } from '@/features/suppressions/FindingSuppression'

type Finding = components['schemas']['FindingListItem']

const severitySources: Record<NonNullable<Finding['severitySource']>, string> = {
  Report: 'Uploaded report',
  Advisory: 'OSV or GitHub',
  Nvd: 'NVD',
}

export function FindingDrawer({ finding, slaIncludesNonProduction, onClose, onTicket, onSuppress }: {
  finding: Finding
  slaIncludesNonProduction?: boolean
  onClose: () => void
  onTicket: () => void
  onSuppress: () => void
}) {
  const panel = useRef<HTMLDialogElement>(null)
  // The cleanup of a layout effect runs before the element leaves the page, which close() needs to give focus back.
  useLayoutEffect(() => {
    const element = panel.current!
    element.showModal()
    return () => element.close()
  }, [])

  const project = useProject(finding.projectId)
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
  const componentsQuery = useQuery<components['schemas']['FindingComponentDetailRef'][]>({
    queryKey: ['projects', finding.projectId, 'findings', finding.id, 'components'],
    queryFn: async ({ signal }) => {
      const { data, error } = await apiClient.GET('/api/v1/projects/{id}/findings/{findingId}/components', {
        params: { path: { id: finding.projectId, findingId: finding.id } },
        signal,
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load finding components'))
      }
      return data
    },
  })
  const info = supported ? query.data : undefined
  // The finding or one of its aliases links to NVD, or takes its severity from there.
  const showsNvd = !license && [id, ...(info?.aliases ?? [])].some(x => /^CVE-/i.test(x))
  const cvssVersion = /^CVSS:(\d\.\d)\//.exec(info?.cvssVector ?? '')?.[1]
  const open = finding.status === 'Open'
  const overdue = finding.sla?.status === 'Breached'
  const excludedFromSla = finding.sla?.status === 'Excluded'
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
            <p className="break-words text-sm">
              <span className="text-muted-foreground">In project </span>
              <Link to={`/projects/${finding.projectId}`} onClick={onClose} className="font-medium text-primary underline underline-offset-2">
                {project.data?.name ?? (project.isError ? 'Open project' : '…')}
              </Link>
              {project.data && (
                <span className="text-muted-foreground">
                  {' '}· {tierLabel(project.data.criticalityTier)} · {project.data.ownerTeam || project.data.ownerEmail || 'No owner set'}
                </span>
              )}
            </p>
          </div>
          <div className="flex shrink-0 items-center gap-1">
            <CopyLinkButton path={`/findings?finding=${finding.id}`} />
            <Button size="icon" variant="ghost" aria-label="Close finding details" onClick={onClose}><X /></Button>
          </div>
        </header>
        <div className="min-h-0 flex-1 space-y-5 overflow-y-auto p-5 text-sm [overflow-wrap:anywhere]">
          <dl className="grid grid-cols-2 gap-3 rounded-lg border bg-muted/30 p-4">
            <div><dt className="text-muted-foreground">First seen</dt><dd>{formatDateShort(finding.firstSeenAt)}</dd></div>
            <div><dt className="text-muted-foreground">SLA due</dt>
              <dd className={overdue ? 'font-semibold text-red-700' : ''}>
                {excludedFromSla
                  ? 'Excluded from SLA'
                  : finding.sla?.status === 'Paused'
                    ? 'Paused'
                    : finding.slaDueAt
                      ? formatDateTime(finding.slaDueAt)
                      : '—'}
              </dd>
            </div>
            <SlaDetails sla={finding.sla} />
            {finding.workItemId && <div><dt className="text-muted-foreground">Ticket</dt>
              <dd><TicketLink projectId={finding.projectId} workItemId={finding.workItemId} workItemUrl={finding.workItemUrl} workItemProvider={finding.workItemProvider} /></dd></div>}
            {!license && <>
              <div><dt className="text-muted-foreground">Severity from</dt><dd>
                {finding.severitySource ? severitySources[finding.severitySource]
                  : finding.severity === 'Unknown' ? 'Not rated' : 'Not recorded'}
              </dd></div>
              <div><dt className="text-muted-foreground">EPSS</dt><dd>{formatEpss(finding.epssScore)}</dd></div>
              <div><dt className="text-muted-foreground">CVSS score</dt><dd>
                {info?.cvssScore != null
                  ? `${toNumber(info.cvssScore).toFixed(1)}${cvssVersion ? ` (v${cvssVersion})` : ''}`
                  : info ? (info.cvssVector ? 'No published score, see the vector' : 'Not rated')
                    : query.isFetching ? 'Loading…' : '—'}
              </dd></div>
            </>}
          </dl>
          <SuppressionSection finding={finding} />
          {!license && <ReachabilitySection reachability={finding.reachability} isKev={finding.isKev} />}
          {(componentsQuery.isPending || (componentsQuery.data && componentsQuery.data.length > 0) || excludedFromSla || (finding.isNonProduction && slaIncludesNonProduction)) && (
            <section className="space-y-2" aria-label="Components">
              <h3 className="font-semibold">Components</h3>
              {excludedFromSla && (
                <p className="rounded-md border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-700">
                  Excluded from SLA: used only by test or dev-only components
                </p>
              )}
              {!excludedFromSla && finding.isNonProduction && slaIncludesNonProduction && (
                <p className="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900">
                  Counts toward SLA: this repository includes test and dev-only components
                </p>
              )}
              {componentsQuery.isPending ? (
                <p className="text-xs text-muted-foreground">Loading components…</p>
              ) : componentsQuery.isError ? (
                <p className="text-xs text-destructive">{componentsQuery.error.message}</p>
              ) : (componentsQuery.data?.length ?? 0) > 0 ? (
                <ul className="space-y-1.5">
                  {componentsQuery.data!.map((c) => (
                    <li
                      key={c.id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-muted/20 px-3 py-2 text-xs"
                    >
                      <div className="min-w-0 space-y-0.5">
                        <p className="break-all font-mono font-medium">{c.path || c.name}</p>
                        {c.solutionPaths.length > 0 && (
                          <p className="text-[11px] text-muted-foreground">
                            Solution: {c.solutionPaths.join(', ')}
                          </p>
                        )}
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <ComponentClassificationBadge classification={c.effective} />
                        <Badge variant={c.isDirect ? 'secondary' : 'outline'} className="text-[10px]">
                          {c.isDirect ? 'Direct' : 'Transitive'}
                        </Badge>
                      </div>
                    </li>
                  ))}
                </ul>
              ) : null}
            </section>
          )}
          {(finding.scope === 'Dev' || finding.scope === 'Test' || finding.isExcluded || finding.isUnconfirmed) && (
            <section className="space-y-1" aria-label="Where this package is used">
              <h3 className="font-semibold">Where it is used</h3>
              {(finding.scope === 'Dev' || finding.scope === 'Test') && (
                <p>
                  {scopeLabel(finding.scope)} dependency: it is used to {finding.scope === 'Dev' ? 'build or develop' : 'run tests for'} the project and does not ship.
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
          {showsNvd && <p className="text-xs text-muted-foreground">{nvdNotice}</p>}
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
              {info.description && <Markdown>{info.description}</Markdown>}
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
        {open && !(finding.workItemId && awaitsSuppressionReview(finding)) && <footer className="flex flex-wrap items-center gap-2 border-t p-4">
          {!finding.workItemId && <Button onClick={onTicket}><Ticket /> Create work item</Button>}
          {!awaitsSuppressionReview(finding) &&
            <Button variant="outline" onClick={onSuppress}><ShieldOff /> Request suppression</Button>}
        </footer>}
      </div>
    </dialog>
  )
}
