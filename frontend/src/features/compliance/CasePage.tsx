import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ArrowLeft } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { apiClient } from '@/lib/api-client'
import { toNumber } from '@/lib/format'
import { Link } from '@/lib/router'
import { DecisionDialog, MeasureDialog, ReopenDialog, StepDialog, TitleDialog } from './CaseDialogs'
import { DraftDialog } from './DraftDialog'
import { changeText, DECISION_LABELS, formatMoment, KIND_LABELS, REASON_LABELS, REPORTS, SCOPE_LABELS, STEP_LABELS, type CraCase, type CraStep, type CraStepResponse } from './cra'
import { ErrorText, Loading, StepBadge, TimeLeft, unwrap, useCaseChange } from './compliance-ui'
import { FindingLine, ReleaseLine } from './SignalsTab'

type Open = { dialog: 'decision' | 'measure' | 'title' | 'reopen' } | { dialog: 'draft' | 'step'; step: CraStep }

export function CasePage({ id }: { id: string }) {
  const [open, setOpen] = useState<Open | null>(null)
  const query = useQuery({
    queryKey: ['cra-case', id],
    refetchInterval: 60_000,
    queryFn: () => unwrap(apiClient.GET('/api/v1/cra-cases/{id}', { params: { path: { id } } })),
  })
  const close = useCaseChange(() => undefined)
  const back = <Link to="/compliance?tab=cases" className="inline-flex items-center gap-1 text-sm text-primary hover:underline"><ArrowLeft className="h-4 w-4" /> All cases</Link>

  // A failed refresh keeps what was loaded, because this page may be needed under time pressure.
  if (!query.data) return <div className="space-y-4">{back}{query.isError ? <ErrorText error={query.error} /> : <Loading />}</div>
  const item = query.data
  const isClosed = item.status === 'Closed'
  const done = () => setOpen(null)

  return (
    <div className="space-y-6">
      {back}
      {query.isError && <p role="alert" className="text-sm text-destructive">This page may be out of date: {query.error.message}</p>}
      <Card data-tour="compliance.case">
        <CardHeader>
          <CardTitle className="text-lg [overflow-wrap:anywhere]">Case {toNumber(item.number)}: {item.title}</CardTitle>
          <CardDescription className="[overflow-wrap:anywhere]">
            {KIND_LABELS[item.kind]}{item.advisoryId && ` · ${item.advisoryId}`} · {item.productName} ({SCOPE_LABELS[item.productScope].toLowerCase()}) · opened {formatMoment(item.openedAt)}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <NextDeadline item={item} />
          <div className="flex flex-wrap gap-2">
            {isClosed ? <Button variant="outline" size="sm" onClick={() => setOpen({ dialog: 'reopen' })}>Open it again</Button> : (
              <>
                <Button variant="outline" size="sm" onClick={() => setOpen({ dialog: 'title' })}>Change the title</Button>
                {item.decision && (
                  <Button variant="outline" size="sm" disabled={close.isPending}
                    onClick={() => close.mutate(() => apiClient.POST('/api/v1/cra-cases/{id}/close', { params: { path: { id } }, body: { version: item.version } }))}>
                    Close the case
                  </Button>
                )}
              </>
            )}
          </div>
          <ErrorText error={close.error} />
        </CardContent>
      </Card>

      <Card data-tour="compliance.decision">
        <CardHeader className="flex flex-row items-start justify-between gap-3 space-y-0">
          <div className="space-y-1.5">
            <CardTitle className="text-base">Decision</CardTitle>
            <CardDescription>
              {item.kind === 'ExploitedVulnerability'
                ? 'It has to be reported when someone attacked your product through this vulnerability. That it is exploited somewhere is not enough.'
                : 'It has to be reported when the incident severely affects the security of your product.'}
            </CardDescription>
          </div>
          {!isClosed && <Button size="sm" variant={item.decision ? 'outline' : 'default'} className="shrink-0" onClick={() => setOpen({ dialog: 'decision' })}>{item.decision ? 'Change' : 'Decide'}</Button>}
        </CardHeader>
        <CardContent className="grid gap-6 text-sm sm:grid-cols-2">
          <div className="space-y-2 [overflow-wrap:anywhere]">
            <p className="font-medium">{item.decision ? DECISION_LABELS[item.decision] : 'Not decided yet'}</p>
            {item.decisionReason && <p>{REASON_LABELS[item.decisionReason]}</p>}
            {item.awareAt && <p>Aware since {formatMoment(item.awareAt)}</p>}
            {item.decisionNote && <p className="whitespace-pre-wrap text-muted-foreground">{item.decisionNote}</p>}
          </div>
          <KnownFacts item={item} />
        </CardContent>
      </Card>

      {item.steps.length > 0 && (
        <Card data-tour="compliance.steps">
          <CardHeader>
            <CardTitle className="text-base">Steps</CardTitle>
            <CardDescription>
              Reports go to the <a href="https://portal.cra-srp.enisa.europa.eu/" target="_blank" rel="noreferrer" className="text-primary hover:underline">reporting platform of ENISA</a>, one
              after the other. The portal prepares the text and records what you did there. It sends nothing itself.
              {item.decision === 'Voluntary' && ' The platform does not take voluntary reports yet.'}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <ul className="divide-y">
              {item.steps.map((step) => (
                <StepRow key={step.step} item={item} step={step} canChange={!isClosed} onOpen={setOpen} />
              ))}
            </ul>
          </CardContent>
        </Card>
      )}

      <History item={item} />

      {open?.dialog === 'decision' && <DecisionDialog item={item} onClose={done} facts={<KnownFacts item={item} />} />}
      {open?.dialog === 'measure' && <MeasureDialog item={item} onClose={done} />}
      {open?.dialog === 'title' && <TitleDialog item={item} onClose={done} />}
      {open?.dialog === 'reopen' && <ReopenDialog item={item} onClose={done} />}
      {open?.dialog === 'step' && <StepDialog item={item} step={open.step} onClose={done} />}
      {open?.dialog === 'draft' && <DraftDialog item={item} step={open.step} onClose={done} onRecord={() => setOpen({ dialog: 'step', step: open.step })} />}
    </div>
  )
}

function NextDeadline({ item }: { item: CraCase }) {
  if (item.closedAt) return <p className="text-sm">Closed {formatMoment(item.closedAt)}</p>
  if (!item.decision) return <p className="text-sm font-medium">No deadline is shown, because nobody decided yet. If this has to be reported, the first 24 hours are already running.</p>
  if (!item.next) return <p className="text-sm">No deadline is running.</p>
  return (
    <div className="rounded-md border p-4">
      <p className="text-sm text-muted-foreground">Next: {STEP_LABELS[item.next.step]}</p>
      <p className="text-2xl"><TimeLeft deadline={item.next.deadline} /></p>
      <p className="text-sm">Due {formatMoment(item.next.deadline)}</p>
    </div>
  )
}

function KnownFacts({ item }: { item: CraCase }) {
  return (
    <div className="space-y-2 text-sm">
      <p className="font-medium">What the portal knows</p>
      {!item.advisoryId ? <p className="text-muted-foreground">Nothing, because the case names no vulnerability.</p>
        : item.findings.length + item.releases.length === 0 ? <p className="text-muted-foreground">No project or release of this product has {item.advisoryId}, as of the last check.</p>
          : (
            <ul className="space-y-2">
              {item.findings.map((f) => <FindingLine key={f.findingId} finding={f} showProject />)}
              {item.releases.map((r) => <ReleaseLine key={r.releaseId} release={r} />)}
            </ul>
          )}
      <p className="text-xs text-muted-foreground">The portal cannot see whether your product was attacked. Look at logs, support requests and reports from users.</p>
    </div>
  )
}

function StepRow({ item, step, canChange, onOpen }: { item: CraCase; step: CraStepResponse; canChange: boolean; onOpen: (open: Open) => void }) {
  const isReport = REPORTS.includes(step.step)
  const isRecorded = step.doneAt !== null || step.notDoneReason !== null
  const hasMeasure = step.step === 'FinalReport' && item.kind === 'ExploitedVulnerability'
  return (
    <li className="flex flex-wrap items-start justify-between gap-3 py-3">
      <div className="min-w-0 flex-1 space-y-1 text-sm [overflow-wrap:anywhere]">
        <div className="flex flex-wrap items-center gap-2 font-medium">{STEP_LABELS[step.step]} <StepBadge state={step.state} deadline={step.deadline} /></div>
        {step.deadline && <p className="text-xs text-muted-foreground">Due {formatMoment(step.deadline)}{!isRecorded && <> · <TimeLeft deadline={step.deadline} /></>}</p>}
        {hasMeasure && <p className="text-xs text-muted-foreground">{item.measureAvailableAt ? `Fix or mitigation available since ${formatMoment(item.measureAvailableAt)}` : 'Due 14 days after a fix or mitigation is available'}</p>}
        {step.doneAt && <p className="text-xs">Done {formatMoment(step.doneAt)}{step.reference && ` · reference ${step.reference}`}</p>}
        {step.notDoneReason && <p className="text-xs">Not needed: {step.notDoneReason}</p>}
        {step.text && (
          <details className="text-xs">
            <summary className="cursor-pointer text-primary">Text that was recorded</summary>
            <pre className="mt-1 whitespace-pre-wrap rounded border bg-muted/40 p-2 font-sans">{step.text}</pre>
          </details>
        )}
      </div>
      {canChange && (
        <div className="flex flex-wrap gap-2">
          {hasMeasure && (
            <Button size="sm" variant="outline" onClick={() => onOpen({ dialog: 'measure' })}>{item.measureAvailableAt ? 'Correct the fix date' : 'Record the fix date'}</Button>
          )}
          {isReport && !isRecorded && (
            <Button size="sm" variant="outline" aria-label={`Prepare the text: ${STEP_LABELS[step.step]}`} onClick={() => onOpen({ dialog: 'draft', step: step.step })}>Prepare the text</Button>
          )}
          <Button size="sm" variant="outline" aria-label={`${isRecorded ? 'Correct' : 'Record'}: ${STEP_LABELS[step.step]}`} onClick={() => onOpen({ dialog: 'step', step: step.step })}>
            {isRecorded ? 'Correct' : 'Record'}
          </Button>
        </div>
      )}
    </li>
  )
}

const ACTIONS: Record<string, string> = {
  Opened: 'Case opened', Decided: 'Decision', DetailsChanged: 'Text changed', MeasureRecorded: 'Fix date', StepRecorded: 'Step', Closed: 'Case closed', Reopened: 'Case opened again',
}

function History({ item }: { item: CraCase }) {
  return (
    <Card data-tour="compliance.history">
      <CardHeader><CardTitle className="text-base">History</CardTitle></CardHeader>
      <CardContent>
        <ol className="divide-y text-sm">
          {item.history.map((entry, index) => (
            <li key={index} className="space-y-1 py-2 [overflow-wrap:anywhere]">
              <div><Badge variant="secondary">{ACTIONS[entry.action] ?? entry.action}</Badge> <span className="text-xs text-muted-foreground">{formatMoment(entry.at)} · {entry.by}</span></div>
              {entry.reason && <p>Reason: {entry.reason}</p>}
              <details className="text-xs text-muted-foreground">
                <summary className="cursor-pointer">What changed</summary>
                <ul className="mt-1 space-y-1">
                  {entry.changes.map((c) => <li key={c.field} className="whitespace-pre-wrap">{changeText(c)}</li>)}
                </ul>
              </details>
            </li>
          ))}
        </ol>
      </CardContent>
    </Card>
  )
}
