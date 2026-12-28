import type { ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import { TriangleAlert } from 'lucide-react'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { toNumber } from '@/lib/format'

export const EMAIL_STATUS_KEY = ['email-status'] as const

export function useEmailStatus(enabled = true) {
  return useQuery({
    enabled,
    queryKey: EMAIL_STATUS_KEY,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/email/status')
      if (!data) throw new Error(extractErrorMessage(error, 'Failed to load the state of e-mail'))
      return data
    },
  })
}

/** Everything that keeps reminders from reaching someone. Shows nothing when e-mail works. */
export function EmailWarning({ link }: { link?: ReactNode }) {
  const { data, error } = useEmailStatus()
  const problems: string[] = []
  if (error) problems.push(`${error.message}, so it is not known whether reminders can be sent.`)
  if (data) {
    const [contacts, retrying, failed] = [toNumber(data.contacts), toNumber(data.retrying), toNumber(data.failed)]
    if (data.state === 'Off') problems.push('E-mail is off. Whoever runs this installation has to set up a mail server.')
    if (data.state === 'Invalid') problems.push('E-mail is not set up correctly. Whoever runs this installation has to correct the settings.')
    if (contacts === 0) problems.push('There is no contact, so nobody would get a reminder.')
    if (retrying > 0) problems.push(`${retrying === 1 ? '1 e-mail' : `${retrying} e-mails`} could not be sent yet. The portal keeps trying.`)
    if (failed > 0) problems.push(`${failed === 1 ? '1 e-mail' : `${failed} e-mails`} of the last 30 days could not be sent, and the portal gave up. An Admin can send them again in Operations.`)
    if (data.lastError) problems.push(`Last problem: ${data.lastError}.`)
  }
  if (problems.length === 0) return null
  return (
    <div role="alert" className="flex gap-3 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-sm">
      <TriangleAlert className="mt-0.5 size-4 shrink-0 text-amber-600 dark:text-amber-400" />
      <div className="space-y-1">
        <p className="font-medium">E-mail reminders need attention</p>
        <ul className="space-y-0.5 text-muted-foreground">{problems.map((problem) => <li key={problem}>{problem}</li>)}</ul>
        {link}
      </div>
    </div>
  )
}
