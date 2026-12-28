import { useState, type FormEvent } from 'react'
import { Mail } from 'lucide-react'
import { AuthLayout, FormError } from '@/features/auth/AuthLayout'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { Link } from '@/lib/router'

export function ForgotPasswordPage() {
  const [email, setEmail] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [sent, setSent] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function onSubmit(event: FormEvent) {
    event.preventDefault()
    setSubmitting(true)
    setError(null)
    try {
      const { error: problem, response } = await apiClient.POST('/api/v1/auth/forgot-password', { body: { email } })
      if (response.ok) setSent(true)
      else setError(extractErrorMessage(problem, `Could not send the request (HTTP ${response.status})`))
    } catch {
      setError('Could not reach the portal. Check your connection and try again.')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <AuthLayout title="Forgot password" description={sent ? undefined : 'We send you a link to choose a new one.'}>
      {sent ? (
        <div role="status" className="space-y-2 text-sm">
          <p>If there is an account for this address, a mail is on its way.</p>
          <p className="text-muted-foreground">
            The link works for one hour. Nothing arrived? Check the spam folder, and wait five minutes before you ask again.
            If that does not help, ask an Admin.
          </p>
        </div>
      ) : (
        <form onSubmit={onSubmit} className="space-y-4" noValidate>
          <div className="space-y-1.5">
            <label htmlFor="fp-email" className="text-sm font-medium">
              Email
            </label>
            <Input
              id="fp-email"
              type="email"
              autoComplete="username"
              autoFocus
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </div>
          <FormError message={error} />
          <Button type="submit" className="w-full" disabled={submitting || !email.trim()}>
            <Mail className="h-4 w-4" />
            {submitting ? 'Sending…' : 'Send link'}
          </Button>
        </form>
      )}
      <Link to="/login" className="block text-sm text-muted-foreground underline-offset-4 hover:underline">
        Back to sign in
      </Link>
    </AuthLayout>
  )
}
