import { useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Field } from '@/features/licenses/package-approval-ui'
import { apiClient, saveBlob } from '@/lib/api-client'
import { problemMessage, type Product } from './cra'
import { ErrorText } from './compliance-ui'

export function EvidenceDialog({ product, onClose }: { product: Product; onClose: () => void }) {
  const [today] = useState(() => new Date().toISOString().slice(0, 10))
  const [form, setForm] = useState({ from: `${today.slice(0, 4)}-01-01`, to: today, format: 'pdf' })
  const set = (change: Partial<typeof form>) => setForm((current) => ({ ...current, ...change }))
  const download = useMutation({
    mutationFn: async () => {
      const { data, error, response } = await apiClient.GET('/api/v1/products/{id}/evidence', {
        params: { path: { id: product.id }, query: form }, parseAs: 'blob',
      })
      if (!data) throw new Error(problemMessage(error))
      const name = /filename="?([^";]+)/.exec(response.headers.get('content-disposition') ?? '')?.[1]
      saveBlob(data as Blob, name ?? `evidence-${form.from}-${form.to}.${form.format}`)
    },
    onSuccess: onClose,
  })

  return (
    <Dialog open onClose={onClose} title={`Evidence report for ${product.name}`}>
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); download.mutate() }}>
        <p className="text-sm text-muted-foreground">
          The releases that were supported in this period with their SBOM hashes and vulnerabilities, the cases that were open, and the
          vulnerabilities that somebody accepted. It says first what the portal does not have.
        </p>
        <p className="text-sm">It contains the full text of the cases. Give it only to people who may know about open vulnerabilities.</p>
        <div className="grid gap-4 sm:grid-cols-3">
          <Field id="evidence-from" label="From *">
            <Input id="evidence-from" type="date" required min="2000-01-01" max={form.to || undefined} value={form.from} onChange={(e) => set({ from: e.target.value })} />
          </Field>
          <Field id="evidence-to" label="To *">
            <Input id="evidence-to" type="date" required min={form.from || undefined} max="2199-12-31" value={form.to} onChange={(e) => set({ to: e.target.value })} />
          </Field>
          <Field id="evidence-format" label="Format">
            <Select id="evidence-format" value={form.format} onChange={(e) => set({ format: e.target.value })}>
              <option value="pdf">PDF</option>
              <option value="html">HTML</option>
              <option value="json">JSON</option>
            </Select>
          </Field>
        </div>
        <ErrorText error={download.error} />
        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" onClick={onClose}>Cancel</Button>
          <Button type="submit" disabled={download.isPending}>{download.isPending ? 'Creating…' : 'Download'}</Button>
        </div>
      </form>
    </Dialog>
  )
}
