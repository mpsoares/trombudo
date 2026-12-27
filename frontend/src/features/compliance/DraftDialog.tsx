import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import type { components } from '@/api/schema'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Textarea } from '@/components/ui/textarea'
import { apiClient } from '@/lib/api-client'
import { toNumber } from '@/lib/format'
import { STEP_LABELS, type CraCase, type CraStep } from './cra'
import { ErrorText, Loading, unwrap, useCaseChange } from './compliance-ui'

type ReportField = components['schemas']['CraReportField']

const GLOSSARY = 'https://www.enisa.europa.eu/topics/product-security/single-reporting-platform-srp/cra-srp-glossary2'

function CopyButton({ text, label }: { text: string; label: string }) {
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle')
  return (
    <Button type="button" variant="outline" size="sm" aria-label={label} onClick={() => {
      // Browsers offer the clipboard only over HTTPS and on localhost.
      void Promise.resolve().then(() => navigator.clipboard.writeText(text)).then(() => setState('copied'), () => setState('failed'))
    }}>
      <span aria-live="polite">{state === 'copied' ? 'Copied' : state === 'failed' ? 'Select the text instead' : 'Copy'}</span>
    </Button>
  )
}

export function DraftDialog({ item, step, onClose, onRecord }: { item: CraCase; step: CraStep; onClose: () => void; onRecord: () => void }) {
  // The version that this text belongs to. The page behind may refresh in the meantime.
  const [version, setVersion] = useState(item.version)
  const [typed, setTyped] = useState<Record<string, string>>({})
  const draft = useQuery({
    queryKey: ['cra-draft', item.id, step],
    queryFn: () => unwrap(apiClient.GET('/api/v1/cra-cases/{id}/steps/{step}/draft', { params: { path: { id: item.id, step } } })),
  })
  const save = useCaseChange((saved) => {
    setVersion(saved.version)
    setTyped({})
  })
  const isDirty = Object.keys(typed).length > 0
  const leave = (then: () => void) => {
    if (!isDirty || window.confirm('Leave without saving what you typed?')) then()
  }
  const missing = draft.data?.fields.filter((f) => f.isMissing && !(typed[f.field] ?? '').trim()) ?? []

  return (
    <Dialog open onClose={() => leave(onClose)} title={`${STEP_LABELS[step]}: prepare the text`} className="max-w-3xl"
      description="Copy each field into the reporting platform. What you type here is kept for the next report too.">
      {!draft.data ? (draft.isError ? <ErrorText error={draft.error} /> : <Loading />) : (
        <form className="space-y-4" onSubmit={(e) => {
          e.preventDefault()
          save.mutate(() => apiClient.PUT('/api/v1/cra-cases/{id}/details', { params: { path: { id: item.id } }, body: { version, fields: typed } }))
        }}>
          <p role="status" className="text-sm">
            {missing.length === 0 ? 'Every required field is filled in.' : <><strong>Still missing:</strong> {missing.map((f) => f.label).join(', ')}</>}
          </p>
          <ul className="space-y-4">
            {draft.data.fields.map((field) => (
              <DraftField key={field.field} field={field} value={typed[field.field] ?? field.value ?? ''}
                onChange={(value) => setTyped({ ...typed, [field.field]: value })} />
            ))}
          </ul>
          <p className="text-xs text-muted-foreground">
            Fields and lengths follow the {draft.data.source}. The form has more optional fields.{' '}
            <a href={GLOSSARY} target="_blank" rel="noreferrer" className="text-primary hover:underline">Open the glossary</a>
          </p>
          <ErrorText error={save.error} />
          <div className="flex flex-wrap justify-end gap-2">
            <Button type="button" variant="outline" onClick={() => leave(onRecord)}>I sent it, record it</Button>
            <Button type="submit" disabled={!isDirty || save.isPending}>{save.isPending ? 'Saving…' : 'Save the text'}</Button>
          </div>
        </form>
      )}
    </Dialog>
  )
}

function DraftField({ field, value, onChange }: { field: ReportField; value: string; onChange: (value: string) => void }) {
  const id = `draft-${field.field}`
  const max = field.maxLength === null ? null : toNumber(field.maxLength)
  return (
    <li className="space-y-1.5 text-sm">
      <div className="flex items-center justify-between gap-2">
        {field.isTyped ? <label htmlFor={id} className="font-medium">{field.label}{field.isRequired && ' *'}</label>
          : <p className="font-medium">{field.label}{field.isRequired && ' *'}</p>}
        {value && <CopyButton text={value} label={`Copy: ${field.label}`} />}
      </div>
      {field.isTyped ? <Textarea id={id} rows={max !== null && max > 300 ? 3 : 1} maxLength={max ?? undefined} value={value} onChange={(e) => onChange(e.target.value)} />
        : <p className="rounded-md border bg-muted/40 px-3 py-2 [overflow-wrap:anywhere]">{value || <span className="text-muted-foreground">Not known to the portal</span>}</p>}
      {max !== null && <p className={value.length > max ? 'text-xs text-destructive' : 'text-xs text-muted-foreground'}>{value.length} of {max} characters</p>}
    </li>
  )
}
