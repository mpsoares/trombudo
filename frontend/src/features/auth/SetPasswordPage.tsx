import { useEffect, useState, type FormEvent } from 'react'
import { KeyRound } from 'lucide-react'
import { AuthLayout, FormError } from '@/features/auth/AuthLayout'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { Link } from '@/lib/router'

/** Opened from a link in an e-mail. Opening it changes nothing, because mail scanners open links too. */
export function SetPasswordPage() {
  const auth = useAuth()
  // The secret value is after the #, which browsers do not send to a server.
  const [token] = useState(() => window.location.hash.slice(1))
  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [state, setState] = useState<'form' | 'done' | 'broken'>(token ? 'form' : 'broken')
  const [error, setError] = useState<string | null>(null)

  const minLength = Number(auth.config?.minPasswordLength ?? 12)

  // Keeps the value out of the history and of a screenshot.
  useEffect(() => window.history.replaceState(null, '', window.location.pathname), [])

  async function onSubmit(event: FormEvent) {
    event.preventDefault()
    setError(null)
    if (newPassword.length < minLength) {
      setError(`The new password must be at least ${minLength} characters.`)
      return
    }
    if (newPassword !== confirmPassword) {
      setError('The new password and its confirmation do not match.')
      return
    }

    setSubmitting(true)
    try {
      const { error: problem, response } = await apiClient.POST('/api/v1/auth/set-password', { body: { token, newPassword } })
      if (response.ok) {
        // A session of this account in this browser has ended.
        await auth.refreshSession()
        setState('done')
      } else if (problem && 'errors' in problem && problem.errors && 'token' in problem.errors) {
        setState('broken')
      } else {
        setError(extractErrorMessage(problem, `Could not set the password (HTTP ${response.status})`))
      }
    } catch {
      setError('Could not reach the portal. Check your connection and try again.')
    } finally {
      setSubmitting(false)
    }
  }

  if (state === 'done') {
    return (
      <AuthLayout title="Password set">
        <p role="status" className="text-sm">
          Your new password works from now on. All earlier sessions of your account have ended.
        </p>
        <Link to="/login" className="block text-sm font-medium underline underline-offset-4">
          Go to sign in
        </Link>
      </AuthLayout>
    )
  }

  if (state === 'broken') {
    return (
      <AuthLayout title="Link does not work">
        <p role="alert" className="text-sm">
          This link was used already, has expired or was replaced by a newer one.
        </p>
        {auth.config?.passwordResetEnabled ? (
          <Link to="/forgot-password" className="block text-sm font-medium underline underline-offset-4">
            Ask for a new link
          </Link>
        ) : (
          <p className="text-sm text-muted-foreground">Ask an Admin for a new one.</p>
        )}
      </AuthLayout>
    )
  }

  return (
    <AuthLayout title="Choose a password" description={`At least ${minLength} characters. Afterwards you sign in with it.`}>
      <form onSubmit={onSubmit} className="space-y-4" noValidate>
        <div className="space-y-1.5">
          <label htmlFor="sp-new" className="text-sm font-medium">
            New password
          </label>
          <Input
            id="sp-new"
            type="password"
            autoComplete="new-password"
            autoFocus
            minLength={minLength}
            required
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
          />
        </div>
        <div className="space-y-1.5">
          <label htmlFor="sp-confirm" className="text-sm font-medium">
            Confirm new password
          </label>
          <Input
            id="sp-confirm"
            type="password"
            autoComplete="new-password"
            required
            value={confirmPassword}
            onChange={(e) => setConfirmPassword(e.target.value)}
          />
        </div>
        <FormError message={error} />
        <Button type="submit" className="w-full" disabled={submitting || !newPassword || !confirmPassword}>
          <KeyRound className="h-4 w-4" />
          {submitting ? 'Saving…' : 'Set password'}
        </Button>
      </form>
    </AuthLayout>
  )
}
