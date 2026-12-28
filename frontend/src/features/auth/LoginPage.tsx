import { useState, type FormEvent } from 'react'
import { LogIn } from 'lucide-react'
import { AuthLayout, FormError } from '@/features/auth/AuthLayout'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { Link, useRouter } from '@/lib/router'

/** Where to go after signing in: the page that sent us here, if it is a path inside the portal. */
function nextPath(search: string): string {
  const next = new URLSearchParams(search).get('next')
  return next && next.startsWith('/') && !next.startsWith('//') && !next.startsWith('/login') ? next : '/dashboard'
}

export function LoginPage() {
  const auth = useAuth()
  const { navigate, search } = useRouter()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const config = auth.config

  async function onSubmit(event: FormEvent) {
    event.preventDefault()
    setSubmitting(true)
    setError(null)
    try {
      const { data, error: problem, response } = await apiClient.POST('/api/v1/auth/login', {
        body: { email, password },
      })
      if (!data) {
        // The server answers every failure with the same "Invalid credentials"; show exactly what it said.
        setError(extractErrorMessage(problem, `Sign-in failed (HTTP ${response.status})`))
        setPassword('')
        return
      }
      auth.setSession(data)
      navigate(data.mustChangePassword ? '/change-password' : nextPath(search), { replace: true })
    } catch {
      setError('Could not reach the portal. Check your connection and try again.')
    } finally {
      setSubmitting(false)
    }
  }

  if (!config) {
    return (
      <AuthLayout title="Sign in">
        {auth.configError ? (
          <FormError message={`Could not load the sign-in settings: ${auth.configError}`} />
        ) : (
          <p className="text-sm text-muted-foreground">Loading…</p>
        )}
      </AuthLayout>
    )
  }

  const showLocal = config.localLoginEnabled
  const showEntra = config.entraIdEnabled

  if (!showLocal && !showEntra) {
    return (
      <AuthLayout title="Sign in" description="This portal does not use interactive sign-in.">
        <p className="text-sm text-muted-foreground">
          {config.devAuthEnabled
            ? 'Local development mode: your role is chosen in the portal header.'
            : 'No sign-in method is configured on the server.'}
        </p>
        {config.devAuthEnabled && (
          <Button className="w-full" onClick={() => navigate('/dashboard')}>
            Continue to the portal
          </Button>
        )}
      </AuthLayout>
    )
  }

  return (
    <AuthLayout title="Sign in" description="Use your Tromba Portal account.">
      {showLocal && (
        <form onSubmit={onSubmit} className="space-y-4" noValidate>
          <div className="space-y-1.5">
            <label htmlFor="login-email" className="text-sm font-medium">
              Email
            </label>
            <Input
              id="login-email"
              type="email"
              autoComplete="username"
              autoFocus
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </div>
          <div className="space-y-1.5">
            <label htmlFor="login-password" className="text-sm font-medium">
              Password
            </label>
            <Input
              id="login-password"
              type="password"
              autoComplete="current-password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </div>
          <FormError message={error} />
          <Button type="submit" className="w-full" disabled={submitting || !email || !password}>
            <LogIn className="h-4 w-4" />
            {submitting ? 'Signing in…' : 'Sign in'}
          </Button>
          {config.passwordResetEnabled ? (
            <Link to="/forgot-password" className="block text-center text-sm text-muted-foreground underline-offset-4 hover:underline">
              Forgot password?
            </Link>
          ) : (
            <p className="text-center text-xs text-muted-foreground">Forgot your password? Ask an Admin for a new one.</p>
          )}
        </form>
      )}

      {showLocal && showEntra && (
        <div className="flex items-center gap-3 text-xs uppercase tracking-wider text-muted-foreground">
          <span className="h-px flex-1 bg-border" />
          or
          <span className="h-px flex-1 bg-border" />
        </div>
      )}

      {showEntra && (
        <div className="space-y-2">
          {/* The Entra ID browser flow ships with B6 (Azure app registration). Until then the button only explains itself. */}
          <Button type="button" variant="outline" className="w-full" disabled>
            Sign in with Microsoft Entra ID
          </Button>
          <p className="text-xs text-muted-foreground">
            Entra ID is enabled on the server. Browser sign-in with Entra ID is not available in this build yet;
            API clients can still use Entra bearer tokens.
          </p>
        </div>
      )}
    </AuthLayout>
  )
}
