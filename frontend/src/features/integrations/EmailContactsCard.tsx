import { useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Mail } from 'lucide-react'
import type { components } from '@/api/schema'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { EMAIL_STATUS_KEY, EmailWarning, useEmailStatus } from '@/features/integrations/EmailWarning'
import { apiClient, extractErrorMessage } from '@/lib/api-client'

const CONTACTS_KEY = ['email-contacts'] as const
const contactsPath = '/api/v1/admin/email-contacts'

type Contact = components['schemas']['EmailContactResponse']

export function EmailContactsCard() {
  const queryClient = useQueryClient()
  const [message, setMessage] = useState<{ text: string; isError: boolean } | null>(null)
  const status = useEmailStatus()
  const contacts = useQuery({
    queryKey: CONTACTS_KEY,
    queryFn: async () => {
      const { data, error } = await apiClient.GET(contactsPath)
      if (!data) throw new Error(extractErrorMessage(error, 'Failed to load the contacts'))
      return data
    },
  })

  const action = useMutation({
    mutationFn: async (run: () => Promise<string>) => run(),
    onMutate: () => setMessage(null),
    onSuccess: (text) => setMessage({ text, isError: false }),
    onError: (error) => setMessage({ text: error.message, isError: true }),
    onSettled: () => Promise.all([
      queryClient.invalidateQueries({ queryKey: CONTACTS_KEY }),
      queryClient.invalidateQueries({ queryKey: EMAIL_STATUS_KEY }),
    ]),
  })

  function add(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const fields = new FormData(form)
    action.mutate(async () => {
      const { error } = await apiClient.POST(contactsPath, {
        body: { name: String(fields.get('name') ?? ''), address: String(fields.get('address') ?? '') },
      })
      if (error) throw new Error(extractErrorMessage(error, 'The contact was not added'))
      form.reset()
      return 'Contact added.'
    })
  }

  function remove(contact: Contact) {
    if (!window.confirm(`Remove ${contact.name} (${contact.address})? No more reminders go to this address.`)) return
    action.mutate(async () => {
      const { error } = await apiClient.DELETE('/api/v1/admin/email-contacts/{id}', { params: { path: { id: contact.id } } })
      if (error) throw new Error(extractErrorMessage(error, 'The contact was not removed'))
      return 'Contact removed.'
    })
  }

  function sendTest(contact: Contact) {
    action.mutate(async () => {
      const { error } = await apiClient.POST('/api/v1/admin/email-contacts/{id}/test', { params: { path: { id: contact.id } } })
      if (error) throw new Error(extractErrorMessage(error, 'The test e-mail was not sent'))
      return `The mail server took the test e-mail to ${contact.address}. Check that it arrived, also in the spam folder.`
    })
  }

  return (
    <Card id="email-contacts" data-tour="admin.email">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <Mail className="size-4" /> E-mail contacts
        </CardTitle>
        <CardDescription>
          The people who will get an e-mail when a legal deadline is near. Reminders start when the portal can record cases with
          deadlines, in a later version. Until then you can add contacts and send them a test. A shared mailbox works too.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <EmailWarning />
        {contacts.isPending && <p role="status" className="text-sm text-muted-foreground">Loading…</p>}
        {contacts.isError && <p role="alert" className="text-sm text-destructive">{contacts.error.message}</p>}
        {contacts.data && contacts.data.length > 0 && (
          <ul className="divide-y rounded-md border">
            {contacts.data.map((contact) => (
              <li key={contact.id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
                <div className="min-w-0 text-sm [overflow-wrap:anywhere]">
                  <p className="font-medium">{contact.name}</p>
                  <p className="text-muted-foreground">{contact.address}</p>
                </div>
                <div className="flex gap-2">
                  <Button type="button" variant="outline" size="sm" disabled={action.isPending || status.data?.state !== 'Ready'}
                    aria-label={`Send a test e-mail to ${contact.address}`} onClick={() => sendTest(contact)}>Send test</Button>
                  <Button type="button" variant="outline" size="sm" disabled={action.isPending}
                    aria-label={`Remove ${contact.address}`} onClick={() => remove(contact)}>Remove</Button>
                </div>
              </li>
            ))}
          </ul>
        )}
        <form className="flex flex-wrap items-end gap-2" onSubmit={add}>
          <label className="min-w-40 flex-1 space-y-1 text-sm">
            Name
            <Input name="name" maxLength={200} required placeholder="Security team" />
          </label>
          <label className="min-w-48 flex-1 space-y-1 text-sm">
            E-mail address
            <Input name="address" type="email" maxLength={254} required placeholder="security@example.com" />
          </label>
          <Button type="submit" disabled={action.isPending}>Add contact</Button>
        </form>
        <p role={message?.isError ? 'alert' : 'status'} className={`text-sm ${message?.isError ? 'text-destructive' : 'text-muted-foreground'}`}>
          {action.isPending ? 'Working…' : message?.text}
        </p>
      </CardContent>
    </Card>
  )
}
