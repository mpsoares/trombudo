import { AlertTriangle, Info } from 'lucide-react'
import { ApiKeysCard } from '@/features/admin/ApiKeysCard'
import { UsersPage } from '@/features/admin/UsersPage'
import { useAuth } from '@/lib/auth-context'

export function AdminAccessSection() {
  const auth = useAuth()
  const isDevMode = auth.devAuthEnabled || auth.config?.mode === 'Dev'
  const localLoginDisabled = auth.config !== null && !auth.config.localLoginEnabled && !isDevMode

  return (
    <div className="space-y-6">
      {isDevMode && (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-lg border border-amber-300 bg-amber-50 p-4 text-sm text-amber-950"
        >
          <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-700" />
          <div className="space-y-1">
            <p className="font-semibold">Development auth mode is active (loopback-only)</p>
            <p className="text-xs leading-relaxed text-amber-900">
              <code className="rounded bg-amber-100 px-1 py-0.5 font-mono">AUTH_MODE=Dev</code> trusts
              the Dev Role switcher header without signing in. It is restricted to the Development
              environment and must only be bound to <code className="font-mono">127.0.0.1</code> —
              never expose this instance to external networks.
            </p>
          </div>
        </div>
      )}

      {localLoginDisabled && (
        <div className="flex items-start gap-3 rounded-lg border bg-muted/40 p-4 text-sm">
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground" />
          <p className="text-xs text-muted-foreground">
            Interactive local password sign-in is disabled while{' '}
            <code className="font-mono">AUTH_MODE={auth.config?.mode}</code>. Local accounts listed
            below cannot sign in until <code className="font-mono">Local</code> or{' '}
            <code className="font-mono">Hybrid</code> mode is enabled.
          </p>
        </div>
      )}

      <UsersPage />
      <ApiKeysCard />
    </div>
  )
}
