import { createContext, useState, type FormEvent } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api, read } from '@/api/client'
import { Button } from '@/components/button'
import { Allocations } from '@/AiBudget'
import { SubscriptionOverview } from '@/Subscriptions'
import { Sandbox } from '@/Sandbox'
import { RegionPanel } from '@/Regions'
import { CompaniesPage } from '@/CompaniesPage'

export const Owner = createContext(false)

export function Access() {
  const { data, error } = useQuery({
    queryKey: ['session'],
    queryFn: () => read(api.GET('/auth/session')),
    retry: false,
    refetchInterval: 15000,
  })
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState(false)
  const [demo, setDemo] = useState(true)

  async function recover(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const values = new FormData(form)
    form.reset()
    setBusy(true)
    try {
      const password = String(values.get('password'))
      if (data?.localPassword) await read(api.POST('/auth/local', { body: { password } }))
      else await read(api.POST('/auth/emergency', { body: { password, code: String(values.get('code')) } }))
      window.location.replace('/')
    } catch {
      setMessage(data?.localPassword ? 'Check your local password or wait a minute and try again.' : 'Sign-in failed. Check both factors or wait before retrying.')
      setBusy(false)
    }
  }

  if (error || !data) return <p className="p-8">{error ? 'Unable to verify your session.' : 'Checking access…'}</p>
  if (!data.managed) return <Owner.Provider value={true}><CompaniesPage /></Owner.Provider>
  if (data.localPassword && !data.signedIn) return (
    <main className="mx-auto mt-20 max-w-sm space-y-6 rounded-lg border p-6">
      <img src="/brand/tromba-logo.svg" alt="Tromba" className="h-8" />
      <h1 className="text-xl font-semibold">Local Operator</h1>
      <p className="text-sm text-muted-foreground">Docker UAT · Owner</p>
      <form className="grid gap-3 text-sm" onSubmit={recover}>
        <input type="hidden" name="username" value="local-owner" autoComplete="username" />
        <label>Password<input required autoFocus className="mt-1 w-full rounded border p-2" name="password" type="password" autoComplete="current-password" /></label>
        <Button disabled={busy}>Sign in</Button>
        {message && <p role="alert">{message}</p>}
      </form>
    </main>
  )
  if (!data.signedIn) return (
    <main className="mx-auto mt-20 max-w-sm space-y-6 rounded-lg border p-6">
      <img src="/brand/tromba-logo.svg" alt="Tromba" className="h-8" />
      <h1 className="text-xl font-semibold">Operator sign-in</h1>
      <a className="block rounded-md bg-primary p-3 text-center text-primary-foreground" href="/auth/login">Sign in with your organization</a>
      <details>
        <summary className="cursor-pointer text-sm">Emergency access</summary>
        <form className="mt-4 grid gap-3 text-sm" onSubmit={recover}>
          <p>Emergency Owner access lasts 15 minutes. All attempts are recorded.</p>
          <label>Password<input required className="mt-1 w-full rounded border p-2" name="password" type="password" autoComplete="current-password" /></label>
          <label>Authenticator code<input required className="mt-1 w-full rounded border p-2" name="code" inputMode="numeric" pattern="[0-9]{6}" autoComplete="one-time-code" /></label>
          <Button disabled={busy}>Verify both factors</Button>
          {message && <p role="alert">{message}</p>}
        </form>
      </details>
    </main>
  )

  const owner = data.roles.includes('Owner')
  return (
    <Owner.Provider value={owner}>
      <div className="mx-auto flex max-w-6xl items-center justify-end gap-4 px-8 pt-4 text-sm">
        {owner && data.sandbox && <Button variant="outline" onClick={() => setDemo(!demo)}>
          {demo ? 'Leave sandbox · Open real UAT' : 'Open Developer Sandbox'}
        </Button>}
        {data.localPassword ? 'Docker UAT · Local Owner' : data.emergency ? 'Emergency Owner · 15 minutes' : data.roles.join(' · ')}
        <Button variant="outline" onClick={async () => {
          try { await read(api.POST('/auth/logout')) } finally { window.location.replace('/') }
        }}>Sign out</Button>
      </div>
      {owner && data.sandbox && demo ? <Sandbox /> : <>
      {(owner || data.roles.includes('Finance')) && <Allocations />}
      {(owner || data.roles.includes('Finance')) && <SubscriptionOverview owner={owner} />}
      {owner || data.roles.includes('Operations')
        ? <RegionPanel owner={owner}><CompaniesPage staged /></RegionPanel>
        : data.roles.includes('Support') ? <CompaniesPage staged={false} /> : null}
      </>}
    </Owner.Provider>
  )
}
