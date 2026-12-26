import { useState, type ReactNode } from 'react'
import { useMutation } from '@tanstack/react-query'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Textarea } from '@/components/ui/textarea'
import { Field } from '@/features/licenses/package-approval-ui'
import { apiClient } from '@/lib/api-client'
import { DECISION_LABELS, fromInput, REASON_LABELS, REPORTS, STEP_LABELS, toInput, type CraCase, type CraStep, type Decision, type NotReportableReason } from './cra'
import { ErrorText, FormButtons, TimeZoneHint, unwrap, useCaseChange } from './compliance-ui'

// Each dialog keeps the version it opened with. The page behind refreshes, and saving must still notice what others changed since.
interface Props {
  item: CraCase
  onClose: () => void
}

function ChangeReason({ value, onChange }: { value: string; onChange: (value: string) => void }) {
  return (
    <Field id="change-reason" label="Reason for the change *" hint="The history keeps the old value and this reason.">
      <Input id="change-reason" required maxLength={2000} value={value} onChange={(e) => onChange(e.target.value)} />
    </Field>
  )
}

function TimeField({ id, label, hint, value, onChange, required = false }: {
  id: string; label: string; hint?: string; value: string; onChange: (value: string) => void; required?: boolean
}) {
  return (
    <div className="space-y-1.5">
      <label htmlFor={id} className="text-sm font-medium">{label}</label>
      <Input id={id} type="datetime-local" required={required} value={value} max={toInput(new Date().toISOString())} onChange={(e) => onChange(e.target.value)} />
      <p className="text-xs text-muted-foreground"><TimeZoneHint>{hint}</TimeZoneHint></p>
    </div>
  )
}

export function DecisionDialog({ item, onClose, facts }: Props & { facts: ReactNode }) {
  const [start] = useState(item)
  const [form, setForm] = useState({
    decision: item.decision ?? ('' as Decision | ''), reason: item.decisionReason ?? ('' as NotReportableReason | ''),
    note: item.decisionNote ?? '', awareAt: toInput(item.awareAt), changeReason: '',
  })
  const set = (change: Partial<typeof form>) => setForm({ ...form, ...change })
  const save = useCaseChange(onClose)
  const awareAt = fromInput(form.awareAt, start.awareAt)
  const isReportable = form.decision === 'Reportable'
  const corrects = isReportable && start.awareAt !== null && awareAt !== start.awareAt

  return (
    <Dialog open onClose={onClose} title="Does this have to be reported?" className="max-w-3xl">
      <div className="grid gap-6 md:grid-cols-[3fr_2fr]">
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault()
            if (!form.decision) return
            const body = {
              version: start.version, decision: form.decision, reason: form.decision === 'NotReportable' ? form.reason || null : null,
              note: form.note || null, awareAt: isReportable ? awareAt : null, changeReason: corrects ? form.changeReason : null,
            }
            save.mutate(() => apiClient.PUT('/api/v1/cra-cases/{id}/decision', { params: { path: { id: item.id } }, body }))
          }}
        >
          <fieldset className="space-y-2 text-sm">
            <legend className="sr-only">Decision</legend>
            {(Object.keys(DECISION_LABELS) as Decision[]).map((decision) => (
              <label key={decision} className="flex items-center gap-2">
                <input type="radio" name="decision" required checked={form.decision === decision} onChange={() => set({ decision })} />
                {DECISION_LABELS[decision]}
              </label>
            ))}
          </fieldset>
          {isReportable && (
            <TimeField id="aware-at" label="When did the company become aware? *" required value={form.awareAt} onChange={(value) => set({ awareAt: value })}
              hint="When someone in the company was reasonably certain, not when this case was opened. All deadlines count from then." />
          )}
          {corrects && <ChangeReason value={form.changeReason} onChange={(changeReason) => set({ changeReason })} />}
          {form.decision === 'Voluntary' && <p className="text-xs text-muted-foreground">Then no legal deadline applies. The reporting platform does not take voluntary reports yet.</p>}
          {form.decision === 'NotReportable' && (
            <Field id="decision-reason" label="Why not? *">
              <Select id="decision-reason" required value={form.reason} onChange={(e) => set({ reason: e.target.value as NotReportableReason })}>
                <option value="">Choose a reason</option>
                {Object.entries(REASON_LABELS).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
              </Select>
            </Field>
          )}
          <Field id="decision-note" label={form.decision === 'NotReportable' ? 'Explanation *' : 'Note'} hint="What you checked and who agreed. An authority may ask for it.">
            <Textarea id="decision-note" required={form.decision === 'NotReportable'} maxLength={4000} value={form.note} onChange={(e) => set({ note: e.target.value })} />
          </Field>
          <ErrorText error={save.error} />
          <FormButtons onClose={onClose} pending={save.isPending}>Save the decision</FormButtons>
        </form>
        {facts}
      </div>
    </Dialog>
  )
}

export function MeasureDialog({ item, onClose }: Props) {
  const [start] = useState(item)
  const [value, setValue] = useState(toInput(item.measureAvailableAt))
  const [changeReason, setChangeReason] = useState('')
  const save = useCaseChange(onClose)
  const time = fromInput(value, start.measureAvailableAt)
  return (
    <Dialog open onClose={onClose} title="Fix or mitigation" description="The final report is due 14 days after users could protect themselves.">
      <form className="space-y-4" onSubmit={(e) => {
        e.preventDefault()
        save.mutate(() => apiClient.PUT('/api/v1/cra-cases/{id}/measure', {
          params: { path: { id: item.id } }, body: { version: start.version, measureAvailableAt: time, changeReason: start.measureAvailableAt ? changeReason : null },
        }))
      }}>
        <TimeField id="measure-at" label="Available since" value={value} onChange={setValue} required={!start.measureAvailableAt}
          hint="A new version, or instructions that keep the vulnerability from being used." />
        {start.measureAvailableAt && <ChangeReason value={changeReason} onChange={setChangeReason} />}
        <ErrorText error={save.error} />
        <FormButtons onClose={onClose} pending={save.isPending}>Save</FormButtons>
      </form>
    </Dialog>
  )
}

export function TitleDialog({ item, onClose }: Props) {
  const [start] = useState(item)
  const [title, setTitle] = useState(item.title)
  const save = useCaseChange(onClose)
  return (
    <Dialog open onClose={onClose} title="Change the title">
      <form className="space-y-4" onSubmit={(e) => {
        e.preventDefault()
        save.mutate(() => apiClient.PUT('/api/v1/cra-cases/{id}/details', { params: { path: { id: item.id } }, body: { version: start.version, title } }))
      }}>
        <Field id="case-title" label="Title *" hint="It becomes the title of the report.">
          <Input id="case-title" required maxLength={255} value={title} onChange={(e) => setTitle(e.target.value)} />
        </Field>
        <ErrorText error={save.error} />
        <FormButtons onClose={onClose} pending={save.isPending}>Save</FormButtons>
      </form>
    </Dialog>
  )
}

export function ReopenDialog({ item, onClose }: Props) {
  const [start] = useState(item)
  const [reason, setReason] = useState('')
  const save = useCaseChange(onClose)
  return (
    <Dialog open onClose={onClose} title="Open the case again">
      <form className="space-y-4" onSubmit={(e) => {
        e.preventDefault()
        save.mutate(() => apiClient.POST('/api/v1/cra-cases/{id}/reopen', { params: { path: { id: item.id } }, body: { version: start.version, reason } }))
      }}>
        <Field id="reopen-reason" label="Reason *">
          <Input id="reopen-reason" required maxLength={2000} value={reason} onChange={(e) => setReason(e.target.value)} />
        </Field>
        <ErrorText error={save.error} />
        <FormButtons onClose={onClose} pending={save.isPending}>Open it again</FormButtons>
      </form>
    </Dialog>
  )
}

type Outcome = 'done' | 'notNeeded' | 'takeBack'

export function StepDialog({ item, step, onClose }: Props & { step: CraStep }) {
  const [start] = useState(item)
  const recorded = start.steps.find((s) => s.step === step)
  const isRecorded = Boolean(recorded?.doneAt ?? recorded?.notDoneReason)
  const isReport = REPORTS.includes(step)
  const [outcome, setOutcome] = useState<Outcome>(recorded?.notDoneReason ? 'notNeeded' : 'done')
  const [form, setForm] = useState({
    doneAt: toInput(recorded?.doneAt), reference: recorded?.reference ?? '', notDoneReason: recorded?.notDoneReason ?? '', text: recorded?.text ?? '', changeReason: '',
  })
  const set = (change: Partial<typeof form>) => setForm({ ...form, ...change })
  const save = useCaseChange(onClose)
  const prepared = useMutation({
    mutationFn: () => unwrap(apiClient.GET('/api/v1/cra-cases/{id}/steps/{step}/draft', { params: { path: { id: item.id, step } } })),
    onSuccess: ({ text }) => setForm((current) => ({ ...current, text })),
  })
  const outcomes: Array<[Outcome, string]> = [
    ['done', 'Done'],
    ...(isReport ? [] : [['notNeeded', 'Not needed'] as [Outcome, string]]),
    ...(isRecorded ? [['takeBack', 'Not done after all'] as [Outcome, string]] : []),
  ]

  return (
    <Dialog open onClose={onClose} title={STEP_LABELS[step]} description={isReport ? 'Records what you sent on the reporting platform. The portal sends nothing.' : undefined}>
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault()
          const body = {
            version: start.version, changeReason: isRecorded ? form.changeReason : null,
            ...(outcome === 'done' && { doneAt: fromInput(form.doneAt, recorded?.doneAt), reference: form.reference || null, text: form.text || null }),
            ...(outcome === 'notNeeded' && { notDoneReason: form.notDoneReason }),
          }
          save.mutate(() => apiClient.PUT('/api/v1/cra-cases/{id}/steps/{step}', { params: { path: { id: item.id, step } }, body }))
        }}
      >
        {outcomes.length > 1 && (
          <fieldset className="flex flex-wrap gap-4 text-sm">
            <legend className="sr-only">State</legend>
            {outcomes.map(([value, label]) => (
              <label key={value} className="flex items-center gap-2">
                <input type="radio" name="outcome" checked={outcome === value} onChange={() => setOutcome(value)} /> {label}
              </label>
            ))}
          </fieldset>
        )}
        {outcome === 'done' && (
          <>
            <TimeField id="done-at" label={isReport ? 'Sent *' : 'Done *'} required value={form.doneAt} onChange={(doneAt) => set({ doneAt })} />
            <Field id="step-reference" label={isReport ? 'Reference *' : 'Reference'} hint={isReport ? 'The number that the reporting platform gave.' : 'A link or ticket, for example.'}>
              <Input id="step-reference" required={isReport} maxLength={200} value={form.reference} onChange={(e) => set({ reference: e.target.value })} />
            </Field>
            <Field id="step-text" label={isReport ? 'What you sent' : 'Text'} hint="Kept with the case as proof.">
              <Textarea id="step-text" rows={6} maxLength={40000} value={form.text} onChange={(e) => set({ text: e.target.value })} />
            </Field>
            {isReport && !form.text && (
              <Button type="button" variant="outline" size="sm" disabled={prepared.isPending} onClick={() => prepared.mutate()}>Fill in the prepared text</Button>
            )}
            <ErrorText error={prepared.error} />
          </>
        )}
        {outcome === 'notNeeded' && (
          <Field id="step-not-done" label="Why is it not needed? *">
            <Textarea id="step-not-done" required maxLength={2000} value={form.notDoneReason} onChange={(e) => set({ notDoneReason: e.target.value })} />
          </Field>
        )}
        {isRecorded && <ChangeReason value={form.changeReason} onChange={(changeReason) => set({ changeReason })} />}
        <ErrorText error={save.error} />
        <FormButtons onClose={onClose} pending={save.isPending}>Save</FormButtons>
      </form>
    </Dialog>
  )
}
