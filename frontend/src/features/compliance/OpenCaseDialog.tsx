import { useState } from 'react'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Field } from '@/features/licenses/package-approval-ui'
import { apiClient } from '@/lib/api-client'
import { Link, useRouter } from '@/lib/router'
import { KIND_LABELS, type CraCase } from './cra'
import { caseLink, ErrorText, FormButtons, Loading, useCaseChange, useProducts } from './compliance-ui'

export interface CaseStart {
  productId: string
  advisoryId: string
  title: string
}

export function OpenCaseDialog({ start, onClose }: { start?: CaseStart; onClose: () => void }) {
  const { navigate } = useRouter()
  const products = useProducts()
  const [form, setForm] = useState({ kind: 'ExploitedVulnerability' as CraCase['kind'], ...(start ?? { productId: '', advisoryId: '', title: '' }) })
  const set = (change: Partial<typeof form>) => setForm({ ...form, ...change })
  const isVulnerability = form.kind === 'ExploitedVulnerability'
  const save = useCaseChange((item) => {
    onClose()
    navigate(caseLink(item.id))
  })

  return (
    <Dialog open onClose={onClose} title="Open a case" description="A case records whether something has to be reported, and by when. Opening one reports nothing.">
      {products.isPending ? <Loading /> : products.isError ? <ErrorText error={products.error} /> : products.data.length === 0 ? (
        <p className="text-sm">
          A case is about a product, and there is none yet. An Admin adds them under{' '}
          <Link to="/compliance?tab=products" className="text-primary hover:underline">Products</Link>.
        </p>
      ) : (
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault()
            save.mutate(() => apiClient.POST('/api/v1/cra-cases', {
              body: { productId: form.productId, kind: form.kind, title: form.title, advisoryId: isVulnerability ? form.advisoryId : null },
            }))
          }}
        >
          <Field id="case-product" label="Product *">
            <Select id="case-product" required value={form.productId} onChange={(e) => set({ productId: e.target.value })}>
              <option value="">Choose a product</option>
              {products.data.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </Select>
          </Field>
          <Field id="case-kind" label="About *" hint="A severe incident is an attack on the product itself, or on the systems used to develop or update it.">
            <Select id="case-kind" value={form.kind} onChange={(e) => set({ kind: e.target.value as CraCase['kind'] })}>
              {Object.entries(KIND_LABELS).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </Select>
          </Field>
          {isVulnerability && (
            <Field id="case-advisory" label="Vulnerability ID" hint="For example CVE-2026-12345. Leave it empty when there is none yet.">
              <Input id="case-advisory" maxLength={200} value={form.advisoryId} onChange={(e) => set({ advisoryId: e.target.value })} />
            </Field>
          )}
          <Field id="case-title" label="Title *" hint="It becomes the title of the report.">
            <Input id="case-title" required maxLength={255} value={form.title} onChange={(e) => set({ title: e.target.value })} />
          </Field>
          <ErrorText error={save.error} />
          <FormButtons onClose={onClose} pending={save.isPending}>Open case</FormButtons>
        </form>
      )}
    </Dialog>
  )
}
