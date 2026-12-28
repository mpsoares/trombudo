import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Plus, Trash2 } from 'lucide-react'
import type { components } from '@/api/schema'
import { ReferenceLinks } from '@/components/ReferenceLinks'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Textarea } from '@/components/ui/textarea'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { formatDateTime, toNumber } from '@/lib/format'
import { ErrorBox, Field, SampleList, plural, selectorText } from './package-approval-ui'

type Rule = components['schemas']['LicenseIdentificationRuleResponse']
type RuleRequest = components['schemas']['LicenseIdentificationRuleRequest']
type Category = components['schemas']['LicenseCategory']

const CATEGORIES: Record<Category, string> = {
  Proprietary: 'Proprietary',
  Permissive: 'Permissive',
  WeakCopyleft: 'Weak copyleft',
  StrongCopyleft: 'Strong copyleft',
}

/** Everything that shows a license or depends on one. */
function useRefreshLicenses() {
  const queryClient = useQueryClient()
  return () => queryClient.invalidateQueries()
}

export function IdentificationRules() {
  const auth = useAuth()
  const [adding, setAdding] = useState(false)
  const [deleting, setDeleting] = useState<Rule | null>(null)

  const rules = useQuery({
    queryKey: ['license-identification-rules'],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/license-identification-rules')
      if (error || !data) throw new Error(extractErrorMessage(error, 'Failed to load identification rules'))
      return data
    },
  })

  return (
    <Card data-tour="licenses.rules">
      <CardHeader className="flex flex-col gap-3 space-y-0 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <CardTitle>Identification rules</CardTitle>
          <CardDescription>
            Say which license packages have when they do not declare one, for example every DevExpress package. A rule covers
            current and future packages. A license policy then decides whether that license is allowed.
          </CardDescription>
        </div>
        {auth.canDecideLicenses && (
          <Button className="shrink-0" onClick={() => setAdding(true)}>
            <Plus className="h-4 w-4" />
            Add rule
          </Button>
        )}
      </CardHeader>
      <CardContent>
        {rules.isPending ? (
          <p className="py-10 text-center text-sm text-muted-foreground">Loading identification rules…</p>
        ) : rules.isError ? (
          <ErrorBox error={rules.error} />
        ) : rules.data.length === 0 ? (
          <p className="py-10 text-center text-sm text-muted-foreground">
            No identification rules yet. Packages without a declared license show as unknown.
          </p>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Packages</TableHead>
                <TableHead>License</TableHead>
                <TableHead>Category</TableHead>
                <TableHead className="text-right">Identified</TableHead>
                <TableHead>Reason</TableHead>
                <TableHead>Added</TableHead>
                {auth.canDecideLicenses && <TableHead className="text-right">Actions</TableHead>}
              </TableRow>
            </TableHeader>
            <TableBody>
              {rules.data.map((rule) => (
                <TableRow key={rule.id}>
                  <TableCell className="break-all font-mono text-sm font-semibold">{selectorText(rule)}</TableCell>
                  <TableCell className="font-mono text-sm"><ReferenceLinks id={rule.licenseId} license /></TableCell>
                  <TableCell>{CATEGORIES[rule.category]}</TableCell>
                  <TableCell className="text-right tabular-nums">{toNumber(rule.packageCount)}</TableCell>
                  <TableCell className="max-w-xs text-xs">
                    {rule.reason}
                    {rule.reference && <span className="block text-muted-foreground">{rule.reference}</span>}
                  </TableCell>
                  <TableCell className="text-xs text-muted-foreground">
                    {rule.createdBy}
                    <span className="block">{formatDateTime(rule.createdAt)}</span>
                  </TableCell>
                  {auth.canDecideLicenses && (
                    <TableCell className="text-right">
                      <Button variant="ghost" size="icon" aria-label={`Delete rule ${selectorText(rule)}`} onClick={() => setDeleting(rule)}>
                        <Trash2 className="h-4 w-4 text-destructive" />
                      </Button>
                    </TableCell>
                  )}
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </CardContent>
      {adding && <AddRuleDialog onClose={() => setAdding(false)} />}
      {deleting && <DeleteRuleDialog rule={deleting} onClose={() => setDeleting(null)} />}
    </Card>
  )
}

function DeleteRuleDialog({ rule, onClose }: { rule: Rule; onClose: () => void }) {
  const refresh = useRefreshLicenses()
  const remove = useMutation({
    mutationFn: async () => {
      const { error } = await apiClient.DELETE('/api/v1/license-identification-rules/{id}', { params: { path: { id: rule.id } } })
      if (error) throw new Error(extractErrorMessage(error, 'Could not delete the rule.'))
    },
    onSuccess: () => {
      void refresh()
      onClose()
    },
  })
  return (
    <Dialog open onClose={onClose} title="Delete identification rule" description={`${selectorText(rule)} → ${rule.licenseId}`}>
      <div className="space-y-4 text-sm">
        <p>
          {plural(toNumber(rule.packageCount), 'package')} will go back to having no known license. Approvals given for{' '}
          {rule.licenseId} stop applying to them.
        </p>
        {remove.isError && <ErrorBox error={remove.error} />}
        <div className="flex justify-end gap-2">
          <Button variant="outline" onClick={onClose}>Cancel</Button>
          <Button variant="destructive" disabled={remove.isPending} onClick={() => remove.mutate()}>
            {remove.isPending ? 'Deleting…' : 'Delete rule'}
          </Button>
        </div>
      </div>
    </Dialog>
  )
}

function AddRuleDialog({ onClose }: { onClose: () => void }) {
  const refresh = useRefreshLicenses()
  const [form, setForm] = useState({
    ecosystem: 'nuget', namePattern: '', versionPattern: '', licenseId: '', category: 'Proprietary' as Category, reason: '', reference: '',
  })
  const set = (change: Partial<typeof form>) => {
    setForm({ ...form, ...change })
    // What was previewed is no longer what would be saved.
    preview.reset()
    save.reset()
  }
  const body: RuleRequest = {
    ...form,
    versionPattern: form.versionPattern.trim() || null,
    reference: form.reference.trim() || null,
  }

  const preview = useMutation({
    mutationFn: async () => {
      const { data, error } = await apiClient.POST('/api/v1/license-identification-rules/preview', { body })
      if (error || !data) throw new Error(extractErrorMessage(error, 'Could not preview the rule.'))
      return data
    },
  })
  const save = useMutation({
    mutationFn: async () => {
      const { error } = await apiClient.POST('/api/v1/license-identification-rules', { body })
      if (error) throw new Error(extractErrorMessage(error, 'Could not save the rule.'))
    },
    onSuccess: () => {
      void refresh()
      onClose()
    },
  })
  const impact = preview.data

  return (
    <Dialog
      open
      onClose={onClose}
      title="Add identification rule"
      description="Fills in the license of packages that do not declare one. A declared license is never replaced."
      className="max-w-2xl"
    >
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault()
          if (impact) save.mutate()
          else preview.mutate()
        }}
      >
        <div className="grid gap-4 sm:grid-cols-[8rem_1fr]">
          <Field id="rule-ecosystem" label="Ecosystem">
            <Select id="rule-ecosystem" value={form.ecosystem} onChange={(e) => set({ ecosystem: e.target.value })}>
              <option value="nuget">nuget</option>
              <option value="npm">npm</option>
            </Select>
          </Field>
          <Field id="rule-name" label="Package name or pattern *" hint="Use * for any ending, such as DevExpress.* or @acme/*">
            <Input id="rule-name" required maxLength={300} value={form.namePattern} placeholder="DevExpress.*"
              onChange={(e) => set({ namePattern: e.target.value })} />
          </Field>
        </div>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field id="rule-license" label="License ID *" hint="For a vendor license, use LicenseRef- and a name.">
            <Input id="rule-license" required maxLength={100} value={form.licenseId} placeholder="LicenseRef-DevExpress"
              onChange={(e) => set({ licenseId: e.target.value })} />
          </Field>
          <Field id="rule-category" label="Category *">
            <Select id="rule-category" value={form.category} onChange={(e) => set({ category: e.target.value as Category })}>
              {Object.entries(CATEGORIES).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </Select>
          </Field>
          <Field id="rule-version" label="Versions" hint="Leave empty for all, or enter 24.1.* or one version.">
            <Input id="rule-version" maxLength={150} value={form.versionPattern} placeholder="All versions"
              onChange={(e) => set({ versionPattern: e.target.value })} />
          </Field>
          <Field id="rule-reference" label="Reference" hint="A contract, ticket or link.">
            <Input id="rule-reference" maxLength={500} value={form.reference} onChange={(e) => set({ reference: e.target.value })} />
          </Field>
        </div>
        <Field id="rule-reason" label="Reason *">
          <Textarea id="rule-reason" required maxLength={1000} value={form.reason} placeholder="Commercial license held by the company"
            onChange={(e) => set({ reason: e.target.value })} />
        </Field>

        {impact && (
          <div role="status" className="space-y-2 rounded-md border bg-muted/30 p-3 text-sm">
            <p className="font-medium">
              {toNumber(impact.identified) === 0
                ? 'No current package would change.'
                : `${plural(toNumber(impact.identified), 'package')} in ${plural(toNumber(impact.projectCount), 'project')} would get this license.`}
            </p>
            {toNumber(impact.declared) > 0 && (
              <p className="text-xs">{plural(toNumber(impact.declared), 'matching package')} already have a license and stay as they are.</p>
            )}
            <p className="text-xs text-muted-foreground">
              {impact.licensePolicy
                ? `The global policy for this license is ${impact.licensePolicy === 'ReviewRequired' ? 'Review required' : impact.licensePolicy}.`
                : 'No global policy covers this license yet, so these packages stay pending. Add one under Policies.'}
            </p>
            <SampleList samples={impact.samples} total={toNumber(impact.identified)} />
          </div>
        )}
        {preview.isError && <ErrorBox error={preview.error} />}
        {save.isError && <ErrorBox error={save.error} />}

        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" onClick={onClose}>Cancel</Button>
          <Button type="submit" disabled={preview.isPending || save.isPending}>
            {impact ? (save.isPending ? 'Saving…' : 'Save rule') : preview.isPending ? 'Checking…' : 'Preview'}
          </Button>
        </div>
      </form>
    </Dialog>
  )
}
