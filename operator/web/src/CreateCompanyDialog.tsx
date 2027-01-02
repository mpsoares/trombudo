import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { api, read, RequestError, type CreateCompanyResponse } from '@/api/client'
import { Button } from '@/components/button'
import { PlacementFields } from '@/Regions'
import type { components } from '@/api/schema'
import { Dialog } from '@/components/dialog'

/** @param unfinished Name of a company whose creation did not finish. The same request continues it. */
export function CreateCompanyDialog({ domain, unfinished, onClose }: { domain?: string | null; unfinished?: string; onClose: () => void }) {
  const client = useQueryClient()
  const [name, setName] = useState(unfinished ?? '')
  const [hostname, setHostname] = useState('')
  const [adminEmail, setAdminEmail] = useState('')
  const [regions, setRegions] = useState<components['schemas']['VerifiedRegions']>()
  const create = useMutation({
    mutationFn: () => read(api.POST('/api/companies', { body: { name, hostname: hostname || null, adminEmail, regions } })),
    onSettled: () => client.invalidateQueries(),
  })
  if (create.data) return <Created {...create.data} address={hostname || `${name}.${domain}`} email={adminEmail} onClose={onClose} />

  const fields = create.error instanceof RequestError ? create.error.fields : {}
  const submit = (event: FormEvent) => {
    event.preventDefault()
    create.mutate()
  }
  return (
    <Dialog title={unfinished ? `Finish creating ${unfinished}` : 'Add a company'} onClose={onClose}>
      <form onSubmit={submit} className="space-y-4">
        <PlacementFields value={regions} change={setRegions} />
        <Field
          label="Short name"
          hint="Small letters, digits and hyphens. It names the namespace and the database, and cannot be changed later."
          errors={fields.name}
          value={name}
          onChange={setName}
          readOnly={!!unfinished}
          required
          focusFirst={!unfinished}
        />
        <Field
          label={domain ? 'Address (optional)' : 'Address'}
          hint={
            (domain ? `Leave it empty for ${name || '<short name>'}.${domain}.` : 'For example acme.portal.example.') +
            (unfinished ? ' If you chose another address before, enter it again.' : '')
          }
          errors={fields.hostname}
          value={hostname}
          onChange={setHostname}
          required={!domain}
        />
        <Field
          label="Email of the first Admin"
          hint="This person signs in first and adds the others. The tool sends no email."
          errors={fields.adminEmail}
          type="email"
          value={adminEmail}
          onChange={setAdminEmail}
          required
          focusFirst={!!unfinished}
        />
        {create.error && (
          <p role="alert" className="rounded-md border border-destructive p-3 text-sm break-words">
            {create.error.message}
          </p>
        )}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" onClick={onClose} disabled={create.isPending}>
            Cancel
          </Button>
          <Button type="submit" disabled={create.isPending}>
            {create.isPending ? 'Starting…' : unfinished ? 'Continue' : 'Create'}
          </Button>
        </div>
      </form>
    </Dialog>
  )
}

function Created({ operation, adminPassword, address, email, onClose }: CreateCompanyResponse & { address: string; email: string; onClose: () => void }) {
  const [copied, setCopied] = useState(false)
  return (
    <Dialog title={`${operation.company} is being created`} onClose={onClose} keepOpen={!!adminPassword}>
      <p className="text-sm">This takes a few minutes. You can close this window and follow it in the list.</p>
      <dl className="space-y-2 text-sm">
        <div>
          <dt className="text-muted-foreground">Address</dt>
          <dd className="break-all">https://{address}</dd>
        </div>
        <div>
          <dt className="text-muted-foreground">First Admin</dt>
          <dd className="break-all">{email}</dd>
        </div>
        <div>
          <dt className="text-muted-foreground">First password</dt>
          <dd>
            {adminPassword ? (
              <span className="flex flex-wrap items-center gap-2">
                <code className="rounded bg-muted px-2 py-1 break-all">{adminPassword}</code>
                <Button size="sm" variant="outline" onClick={() => navigator.clipboard.writeText(adminPassword).then(() => setCopied(true))}>
                  {copied ? 'Copied' : 'Copy'}
                </Button>
              </span>
            ) : (
              <>
                An earlier attempt created it. It is in the Secret <code>tromba-portal</code> of the namespace, under{' '}
                <code>bootstrap-admin-password</code>.
              </>
            )}
          </dd>
        </div>
      </dl>
      {adminPassword && (
        <p className="text-sm font-medium">The password is shown only now. The portal asks for a new one at the first sign-in.</p>
      )}
      <div className="flex justify-end">
        <Button onClick={onClose}>{adminPassword ? 'I have saved the password' : 'Close'}</Button>
      </div>
    </Dialog>
  )
}

function Field({
  label,
  hint,
  errors,
  onChange,
  focusFirst,
  ...input
}: { label: string; hint: string; errors?: string[]; focusFirst?: boolean; onChange: (value: string) => void } & Omit<
  React.InputHTMLAttributes<HTMLInputElement>,
  'onChange'
>) {
  const id = label.replace(/\W+/g, '-').toLowerCase()
  return (
    <div className="space-y-1">
      <label htmlFor={id} className="text-sm font-medium">
        {label}
      </label>
      <input
        id={id}
        {...input}
        data-focus-first={focusFirst || undefined}
        onChange={(event) => onChange(event.target.value.trim())}
        autoComplete="off"
        spellCheck={false}
        aria-invalid={!!errors}
        aria-describedby={`${id}-hint`}
        className="h-9 w-full rounded-md border border-input bg-background px-3 text-sm read-only:bg-muted focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none aria-invalid:border-destructive"
      />
      <p id={`${id}-hint`} className={errors ? 'text-sm text-destructive' : 'text-sm text-muted-foreground'}>
        {errors?.join(' ') ?? hint}
      </p>
    </div>
  )
}
