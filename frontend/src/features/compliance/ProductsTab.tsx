import { useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { Plus } from 'lucide-react'
import type { components } from '@/api/schema'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Textarea } from '@/components/ui/textarea'
import { useCompanyProfile } from '@/features/admin/company-profile'
import { Field } from '@/features/licenses/package-approval-ui'
import { apiClient } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { toNumber } from '@/lib/format'
import { countryName, problemMessage, SCOPE_LABELS, type Product } from './cra'
import { EvidenceDialog } from './EvidenceDialog'
import { ErrorText, FormButtons, Loading, unwrap, useProducts, useRefreshCompliance } from './compliance-ui'

type MemberState = components['schemas']['EuMemberState']

const EU: MemberState[] = ['AT', 'BE', 'BG', 'CY', 'CZ', 'DE', 'DK', 'EE', 'ES', 'FI', 'FR', 'GR', 'HR', 'HU', 'IE', 'IT', 'LT', 'LU', 'LV', 'MT', 'NL', 'PL', 'PT', 'RO', 'SE', 'SI', 'SK']
const EU_BY_NAME = EU.map((code) => ({ code, name: countryName(code) })).sort((a, b) => a.name.localeCompare(b.name))

export function ProductsTab() {
  const { isAdmin } = useAuth()
  const products = useProducts()
  const refresh = useRefreshCompliance()
  const [editing, setEditing] = useState<Product | 'new' | null>(null)
  const [reporting, setReporting] = useState<Product | null>(null)
  const remove = useMutation({
    mutationFn: async (product: Product) => {
      const { error } = await apiClient.DELETE('/api/v1/products/{id}', { params: { path: { id: product.id } } })
      if (error) throw new Error(problemMessage(error))
    },
    onSuccess: refresh,
  })

  return (
    <Card data-tour="compliance.products">
      <CardHeader className="flex flex-col gap-3 space-y-0 sm:flex-row sm:items-start sm:justify-between">
        <div className="space-y-1.5">
          <CardTitle className="text-base">Products</CardTitle>
          <CardDescription>
            What your company sells, and which projects it is built from. The obligations count per product, so every case belongs to one.
            {!isAdmin && ' An Admin manages this list.'}
          </CardDescription>
        </div>
        {isAdmin && <Button className="shrink-0" onClick={() => setEditing('new')}><Plus className="h-4 w-4" /> Add product</Button>}
      </CardHeader>
      <CardContent className="space-y-4">
        <ErrorText error={remove.error} />
        {products.isPending ? <Loading /> : products.isError ? <ErrorText error={products.error} /> : products.data.length === 0 ? (
          <p className="py-10 text-center text-sm text-muted-foreground">
            A company that sells software or devices in the EU needs this list to report attacks on its products in time.{' '}
            {isAdmin ? 'Add what you sell. If you sell no software, you can ignore this page.' : 'An Admin adds the products. If your company sells no software, you can ignore this page.'}
          </p>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Product</TableHead>
                <TableHead>Scope</TableHead>
                <TableHead>Projects</TableHead>
                <TableHead>EU countries</TableHead>
                <TableHead className="text-right">Open cases</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {products.data.map((product) => (
                <TableRow key={product.id} className="align-top">
                  <TableCell className="[overflow-wrap:anywhere]">
                    <p className="font-medium">{product.name}</p>
                    <p className="text-xs text-muted-foreground">{product.manufacturer}</p>
                  </TableCell>
                  <TableCell className="max-w-xs text-sm [overflow-wrap:anywhere]">
                    {SCOPE_LABELS[product.scope]}
                    {product.scopeReason && <p className="text-xs text-muted-foreground">{product.scopeReason}</p>}
                  </TableCell>
                  <TableCell className="text-sm [overflow-wrap:anywhere]">
                    {product.projects.length === 0 ? <span className="text-muted-foreground">None</span>
                      : product.projects.map((p) => p.isArchived ? `${p.name} (archived)` : p.name).join(', ')}
                  </TableCell>
                  <TableCell className="text-sm">
                    {product.memberStates.length === 0 ? <span className="text-muted-foreground">None given</span>
                      : product.memberStates.length === EU.length ? 'All' : product.memberStates.join(', ')}
                  </TableCell>
                  <TableCell className="text-right text-sm tabular-nums">{toNumber(product.openCases)}</TableCell>
                  <TableCell>
                    <div className="flex flex-wrap justify-end gap-2">
                      <Button type="button" variant="outline" size="sm" aria-label={`Evidence report for ${product.name}`} onClick={() => setReporting(product)}>Evidence report</Button>
                      {isAdmin && <>
                        <Button type="button" variant="outline" size="sm" aria-label={`Edit ${product.name}`} onClick={() => setEditing(product)}>Edit</Button>
                        <Button type="button" variant="outline" size="sm" aria-label={`Delete ${product.name}`}
                          disabled={remove.isPending || toNumber(product.cases) + toNumber(product.releases) > 0}
                          title={toNumber(product.cases) + toNumber(product.releases) > 0 ? 'It has cases or releases, and their records have to be kept.' : undefined}
                          onClick={() => { if (window.confirm(`Delete the product ${product.name}? Its projects stay.`)) remove.mutate(product) }}>
                          Delete
                        </Button>
                      </>}
                    </div>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </CardContent>
      {editing && <ProductDialog product={editing === 'new' ? null : editing} onClose={() => setEditing(null)} />}
      {reporting && <EvidenceDialog product={reporting} onClose={() => setReporting(null)} />}
    </Card>
  )
}

function ProductDialog({ product, onClose }: { product: Product | null; onClose: () => void }) {
  const refresh = useRefreshCompliance()
  const company = useCompanyProfile()
  const [form, setForm] = useState({
    name: product?.name ?? '', manufacturer: product?.manufacturer ?? null as string | null, scope: product?.scope ?? 'Undecided' as Product['scope'],
    scopeReason: product?.scopeReason ?? '', memberStates: product?.memberStates ?? [],
    projects: (product?.projects ?? []).map(({ id, name }) => ({ id, name })),
  })
  // Null until somebody types, so the suggestion can still arrive but never overwrites anything.
  const manufacturer = form.manufacturer ?? company.data?.name ?? ''
  const set = (change: Partial<typeof form>) => setForm((current) => ({ ...current, ...change }))
  const toggle = <T,>(list: T[], item: T, isOn: boolean) => (isOn ? [...list, item] : list.filter((x) => x !== item))
  const save = useMutation({
    mutationFn: () => {
      const { projects, ...rest } = form
      const body = { ...rest, manufacturer, projectIds: projects.map((p) => p.id), version: product?.version ?? null }
      return unwrap<Product>(product
        ? apiClient.PUT('/api/v1/products/{id}', { params: { path: { id: product.id } }, body })
        : apiClient.POST('/api/v1/products', { body }))
    },
    onSuccess: () => {
      refresh()
      onClose()
    },
  })

  return (
    <Dialog open onClose={onClose} title={product ? `Edit ${product.name}` : 'Add product'} className="max-w-2xl">
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); save.mutate() }}>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field id="product-name" label="Name *">
            <Input id="product-name" required maxLength={200} value={form.name} onChange={(e) => set({ name: e.target.value })} />
          </Field>
          <Field id="product-manufacturer" label="Manufacturer *" hint="The company that sells it, as named in a report.">
            <Input id="product-manufacturer" required maxLength={200} value={manufacturer} onChange={(e) => set({ manufacturer: e.target.value })} />
          </Field>
        </div>
        <Field id="product-scope" label="Is it covered by the Cyber Resilience Act?" hint="Ask your legal team when unsure. While it is not decided, it is treated like a product in scope.">
          <Select id="product-scope" value={form.scope} onChange={(e) => set({ scope: e.target.value as Product['scope'] })}>
            {Object.entries(SCOPE_LABELS).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </Select>
        </Field>
        <Field id="product-reason" label={form.scope === 'Undecided' ? 'Reason' : 'Reason *'}>
          <Textarea id="product-reason" required={form.scope !== 'Undecided'} maxLength={2000} value={form.scopeReason} onChange={(e) => set({ scopeReason: e.target.value })} />
        </Field>
        <ProjectPicker selected={form.projects} onChange={(projects) => set({ projects })} />
        <fieldset className="space-y-2">
          <legend className="text-sm font-medium">EU countries where it is available</legend>
          <div className="flex gap-3 text-xs">
            <button type="button" className="text-primary hover:underline" onClick={() => set({ memberStates: [...EU] })}>Select all</button>
            <button type="button" className="text-primary hover:underline" onClick={() => set({ memberStates: [] })}>Select none</button>
          </div>
          <div className="grid grid-cols-2 gap-x-4 gap-y-1 text-sm sm:grid-cols-3">
            {EU_BY_NAME.map(({ code, name }) => (
              <label key={code} className="flex items-center gap-2">
                <input type="checkbox" checked={form.memberStates.includes(code)} onChange={(e) => set({ memberStates: toggle(form.memberStates, code, e.target.checked) })} />
                {name}
              </label>
            ))}
          </div>
        </fieldset>
        <ErrorText error={save.error} />
        <FormButtons onClose={onClose} pending={save.isPending}>Save</FormButtons>
      </form>
    </Dialog>
  )
}

type Choice = { id: string; name: string }

function ProjectPicker({ selected, onChange }: { selected: Choice[]; onChange: (projects: Choice[]) => void }) {
  const [search, setSearch] = useState('')
  const found = useQuery({
    queryKey: ['projects', 'product-picker', search],
    placeholderData: (previous) => previous,
    queryFn: () => unwrap(apiClient.GET('/api/v1/projects', { params: { query: { search: search || undefined, page: 1, pageSize: 50 } } })),
  })
  // What is chosen stays in the list, also when the search does not find it.
  const choices = [...selected, ...(found.data?.items ?? []).filter((p) => !selected.some((s) => s.id === p.id))]
  return (
    <fieldset className="space-y-2">
      <legend className="text-sm font-medium">Projects it is built from</legend>
      <Input type="search" aria-label="Search projects" placeholder="Search projects" value={search} onChange={(e) => setSearch(e.target.value)} />
      <div className="max-h-40 space-y-1 overflow-y-auto rounded-md border p-2 text-sm">
        {choices.map(({ id, name }) => {
          const isOn = selected.some((s) => s.id === id)
          return (
            <label key={id} className="flex items-center gap-2 [overflow-wrap:anywhere]">
              <input type="checkbox" checked={isOn} onChange={() => onChange(isOn ? selected.filter((s) => s.id !== id) : [...selected, { id, name }])} />
              {name}
            </label>
          )
        })}
        {choices.length === 0 && <p className="text-muted-foreground">{found.isPending ? 'Loading…' : 'No project found.'}</p>}
      </div>
      <ErrorText error={found.error} />
      {toNumber(found.data?.totalCount) > 50 && <p className="text-xs text-muted-foreground">Only the first 50 are listed. Search for others.</p>}
    </fieldset>
  )
}
