import { useState, type FormEvent } from 'react'
import { KeyRound } from 'lucide-react'
import { AuthLayout, FormError } from '@/features/auth/AuthLayout'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { Link, useRouter } from '@/lib/router'

export function ChangePasswordPage() {
  const auth = useAuth()
  const { navigate } = useRouter()
  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const minLength = Number(auth.config?.minPasswordLength ?? 12)
  const forced = auth.mustChangePassword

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
      const { error: problem, response } = await apiClient.POST('/api/v1/auth/change-password', {
        body: { currentPassword, newPassword },
      })
      if (!response.ok) {
        setError(extractErrorMessage(problem, `Could not change the password (HTTP ${response.status})`))
        return
      }
      // The server keeps this session alive with a fresh cookie; re-read the user so mustChangePassword clears.
      await auth.refreshSession()
      navigate('/dashboard', { replace: true })
    } catch {
      setError('Could not reach the portal. Check your connection and try again.')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <AuthLayout
      title="Change password"
      description={
        forced
          ? 'You must choose a new password before you can use the portal.'
          : `Choose a new password of at least ${minLength} characters.`
      }
    >
      <form onSubmit={onSubmit} className="space-y-4" noValidate>
        <div className="space-y-1.5">
          <label htmlFor="cp-current" className="text-sm font-medium">
            {forced ? 'Temporary password' : 'Current password'}
          </label>
          <Input
            id="cp-current"
            type="password"
            autoComplete="current-password"
            autoFocus
            required
            value={currentPassword}
            onChange={(e) => setCurrentPassword(e.target.value)}
          />
        </div>
        <div className="space-y-1.5">
          <label htmlFor="cp-new" className="text-sm font-medium">
            New password
          </label>
          <Input
            id="cp-new"
            type="password"
            autoComplete="new-password"
            minLength={minLength}
            required
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
          />
        </div>
        <div className="space-y-1.5">
          <label htmlFor="cp-confirm" className="text-sm font-medium">
            Confirm new password
          </label>
          <Input
            id="cp-confirm"
            type="password"
            autoComplete="new-password"
            required
            value={confirmPassword}
            onChange={(e) => setConfirmPassword(e.target.value)}
          />
        </div>
        <FormError message={error} />
        <Button
          type="submit"
          className="w-full"
          disabled={submitting || !currentPassword || !newPassword || !confirmPassword}
        >
          <KeyRound className="h-4 w-4" />
          {submitting ? 'Saving…' : 'Change password'}
        </Button>
      </form>

      <div className="flex items-center justify-between text-sm">
        {!forced && (
          <Link to="/dashboard" className="text-muted-foreground underline-offset-4 hover:underline">
            Cancel
          </Link>
        )}
        {auth.canSignOut && (
          <button
            type="button"
            className="ml-auto text-muted-foreground underline-offset-4 hover:underline"
            onClick={() => void auth.signOut().then(() => navigate('/login', { replace: true }))}
          >
            Sign out
          </button>
        )}
      </div>
    </AuthLayout>
  )
}
