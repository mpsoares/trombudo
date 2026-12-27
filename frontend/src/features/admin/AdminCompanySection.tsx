import { type FormEvent } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Building2 } from 'lucide-react'
import type { components } from '@/api/schema'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { COMPANY_KEY, useCompanyProfile } from '@/features/admin/company-profile'
import { problemMessage } from '@/features/compliance/cra'
import { Field } from '@/features/licenses/package-approval-ui'
import { apiClient } from '@/lib/api-client'
import { formatDateTime } from '@/lib/format'

type Profile = components['schemas']['CompanyProfileResponse']

export function AdminCompanySection() {
  const company = useCompanyProfile()
  return (
    <Card data-tour="admin.company">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <Building2 className="size-4 text-primary" /> Company details
        </CardTitle>
        <CardDescription>
          Who your company is. A new product under Compliance gets this name as its manufacturer, and CycloneDX
          and SPDX 3 files name the company as their creator.
        </CardDescription>
      </CardHeader>
      <CardContent>
        {company.isPending && <p role="status" className="text-sm text-muted-foreground">Loading…</p>}
        {company.isError && <p role="alert" className="text-sm text-destructive">{company.error.message}</p>}
        {company.data && <CompanyForm profile={company.data} />}
      </CardContent>
    </Card>
  )
}

function CompanyForm({ profile }: { profile: Profile }) {
  const queryClient = useQueryClient()
  const save = useMutation({
    mutationFn: async (body: components['schemas']['SaveCompanyProfileRequest']) => {
      const { data, error } = await apiClient.PUT('/api/v1/company-profile', { body })
      if (!data) throw new Error(problemMessage(error))
      return data
    },
    onSuccess: (saved) => queryClient.setQueryData(COMPANY_KEY, saved),
  })

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const fields = new FormData(event.currentTarget)
    const text = (name: string) => String(fields.get(name) ?? '').trim() || null
    save.mutate({ name: text('name'), website: text('website'), contactEmail: text('contactEmail') })
  }

  return (
    <form className="max-w-xl space-y-4" onSubmit={submit}>
      <Field id="company-name" label="Name *" hint="The legal name, as it should appear in documents.">
        <Input id="company-name" name="name" required maxLength={200} defaultValue={profile.name ?? ''} />
      </Field>
      <Field id="company-email" label="Contact e-mail" hint="Better a shared mailbox than the address of one person.">
        <Input id="company-email" name="contactEmail" type="email" maxLength={254} placeholder="security@example.com" defaultValue={profile.contactEmail ?? ''} />
      </Field>
      <Field id="company-website" label="Website" hint="Used when there is no contact e-mail.">
        <Input id="company-website" name="website" type="url" maxLength={500} placeholder="https://example.com" defaultValue={profile.website ?? ''} />
      </Field>
      <p className="text-sm text-muted-foreground">
        Enter an e-mail, a website or both. These details are written into CycloneDX and SPDX 3 files, where customers can see them.
      </p>
      <div className="flex flex-wrap items-center gap-3">
        <Button type="submit" disabled={save.isPending}>{save.isPending ? 'Saving…' : 'Save'}</Button>
        <p role={save.isError ? 'alert' : 'status'} className={`text-sm ${save.isError ? 'text-destructive' : 'text-muted-foreground'}`}>
          {save.isError ? save.error.message : save.isSuccess ? 'Saved.' : ''}
        </p>
      </div>
      {profile.updatedAtUtc && (
        <p className="text-xs text-muted-foreground">Last changed by {profile.updatedBy} on {formatDateTime(profile.updatedAtUtc)}.</p>
      )}
    </form>
  )
}
