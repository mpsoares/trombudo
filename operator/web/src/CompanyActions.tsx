import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, useContext } from 'react'
import { Owner } from '@/Access'
import { api, read, type Company, type Operation } from '@/api/client'
import { Backups } from '@/Backups'
import { Button } from '@/components/button'
import { Dialog } from '@/components/dialog'

const words: Record<Operation['action'], { running: string; done: string; failed: string }> = {
  Policy: { running: 'Publishing settings', done: 'Settings published', failed: 'Publishing settings' },
  Create: { running: 'Being created', done: 'Created', failed: 'Creating' },
  Suspend: { running: 'Being suspended', done: 'Suspended', failed: 'Suspending' },
  Resume: { running: 'Being resumed', done: 'Resumed', failed: 'Resuming' },
  Backup: { running: 'Being backed up', done: 'Backed up', failed: 'The backup' },
  Upgrade: { running: 'Being upgraded', done: 'Upgraded', failed: 'The upgrade' },
  Remove: { running: 'Being removed', done: 'Removed', failed: 'Removing' },
}

export function describe({ action, result }: Operation) {
  if (result === 'Running') return words[action].running
  if (result === 'Succeeded') return words[action].done
  return `${words[action].failed} ${result === 'Failed' ? 'failed' : 'was interrupted, because the tool stopped'}`
}

export const isRunning = (company: Company) => company.lastOperation?.result === 'Running'
export const hasFailed = (company: Company) => ['Failed', 'Interrupted'].includes(company.lastOperation?.result ?? '')

type Action = 'suspend' | 'resume' | 'backup' | 'upgrade' | 'remove'

/** @param manage False while the database server does not answer. The backups are needed most at that moment, so they stay. */
export function CompanyActions({
  company,
  manage,
  portalVersion,
  onFinish,
}: {
  company: Company
  manage: boolean
  portalVersion: string
  onFinish: () => void
}) {
  const [asking, setAsking] = useState<Action>()
  const owner = useContext(Owner)
  const [showDetails, setShowDetails] = useState(false)
  const last = company.lastOperation
  const again = hasFailed(company) ? last?.action : undefined
  const suspended = company.state === 'Suspended'
  const settled = company.state === 'Running' || company.state === 'NotReady' || suspended

  const offered: [Action, string, boolean][] = [
    ['upgrade', `Upgrade to ${portalVersion}`, company.versionStatus === 'Behind' || again === 'Upgrade'],
    ['backup', 'Back up', true],
    ['suspend', 'Suspend', !suspended || again === 'Suspend'],
    ['resume', 'Resume', suspended || again === 'Resume'],
    ['remove', 'Remove', suspended],
  ]

  return (
    <div className="space-y-3 text-sm sm:col-span-3">
      {last && hasFailed(company) && (
        <div role="status" className="rounded-md border border-destructive p-3 break-words">
          <p className="font-medium">{describe(last)}.</p>
          {last.error && <p>{last.error}</p>}
          {last.action === 'Upgrade' && company.versionStatus === 'Current' && (
            <p>The new version may have changed the database already. Try the upgrade again, or restore the last backup as the guide describes.</p>
          )}
        </div>
      )}
      <div className="flex flex-wrap gap-2">
        {owner && manage && again === 'Create' && (
          <Button size="sm" onClick={onFinish}>
            Finish creating
          </Button>
        )}
        {manage &&
          settled &&
          !isRunning(company) &&
          offered.map(
            ([action, label, shown]) =>
              shown && (owner || action === 'upgrade' || action === 'backup') && (
                <Button key={action} size="sm" variant="outline" onClick={() => setAsking(action)}>
                  {label}
                </Button>
              ),
          )}
        {(last || !manage) && (
          <Button size="sm" variant="ghost" aria-expanded={showDetails} onClick={() => setShowDetails(!showDetails)}>
            {showDetails ? 'Hide' : 'Show'} backups{manage && ' and history'}
          </Button>
        )}
      </div>
      {showDetails && (
        <div className="grid gap-6 sm:grid-cols-2">
          <section className="space-y-2">
            <h3 className="font-medium">Backups</h3>
            <Backups name={company.name} version={`${last?.id} ${last?.result}`} />
          </section>
          {manage && (
            <section className="space-y-2">
              <h3 className="font-medium">History</h3>
              <History name={company.name} lastId={last?.id} lastResult={last?.result} />
            </section>
          )}
        </div>
      )}
      {asking && <ConfirmDialog company={company} action={asking} portalVersion={portalVersion} onClose={() => setAsking(undefined)} />}
    </div>
  )
}

const buttons: Record<Action, string> = { suspend: 'Suspend', resume: 'Resume', backup: 'Back up', upgrade: 'Upgrade', remove: 'Remove' }

function ConfirmDialog({
  company,
  action,
  portalVersion,
  onClose,
}: {
  company: Company
  action: Action
  portalVersion: string
  onClose: () => void
}) {
  const client = useQueryClient()
  const [typed, setTyped] = useState('')
  const [skipBackup, setSkipBackup] = useState(false)
  const change = useMutation({
    mutationFn: () => {
      const options = { params: { path: { name: company.name } } }
      switch (action) {
        case 'suspend':
          return read(api.POST('/api/companies/{name}/suspend', options))
        case 'resume':
          return read(api.POST('/api/companies/{name}/resume', options))
        case 'backup':
          return read(api.POST('/api/companies/{name}/backup', options))
        case 'upgrade':
          return read(api.POST('/api/companies/{name}/upgrade', options))
        case 'remove':
          return read(api.DELETE('/api/companies/{name}', { ...options, body: { name: typed, skipBackup } }))
      }
    },
    onSuccess: onClose,
    onSettled: () => client.invalidateQueries(),
  })

  return (
    <Dialog title={`${buttons[action]} ${company.name}?`} onClose={onClose}>
      <form
        className="space-y-4 text-sm"
        onSubmit={(event) => {
          event.preventDefault()
          change.mutate()
        }}
      >
        {action === 'suspend' && (
          <p>Nobody of this company can sign in, and its pipelines cannot reach the portal, until you resume it. The data stays.</p>
        )}
        {action === 'resume' && (
          <p>The portal of this company starts again with the version it had. People can sign in and pipelines can upload.</p>
        )}
        {action === 'backup' && (
          <p>
            Saves the database, the encryption keys and the reports. The portal keeps running. The tool keeps the last five backups of a
            company and deletes older ones.
          </p>
        )}
        {action === 'upgrade' && (
          <>
            <p>
              From version {company.version} to {portalVersion}. The tool makes a backup first, and changes nothing if that fails. Then the
              portal of this company is unavailable for a moment.
            </p>
            <p className="font-medium">There is no way back except to restore the backup by hand.</p>
          </>
        )}
        {action === 'remove' && (
          <>
            <p className="font-medium">This cannot be undone.</p>
            <p>
              It deletes all projects, scans, findings, reports, users and settings of this company, with its database and its namespace.
            </p>
            <p>Automatic backups of the database server, and disks that the cluster keeps, still hold data. The guide says how to delete them.</p>
            <p>Backups in this tool stay until you delete them, also those from before.</p>
            <label className="flex items-start gap-2">
              <input type="checkbox" className="mt-0.5" checked={!skipBackup} onChange={(event) => setSkipBackup(!event.target.checked)} />
              <span>Make a last backup first.</span>
            </label>
            <div className="space-y-1">
              <label htmlFor="typed-name" className="font-medium">
                Type {company.name} to confirm
              </label>
              <input
                id="typed-name"
                data-focus-first
                value={typed}
                onChange={(event) => setTyped(event.target.value)}
                autoComplete="off"
                spellCheck={false}
                className="h-9 w-full rounded-md border border-input bg-background px-3 focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
              />
            </div>
          </>
        )}
        {change.error && (
          <p role="alert" className="rounded-md border border-destructive p-3 break-words">
            {change.error.message}
          </p>
        )}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" onClick={onClose} disabled={change.isPending}>
            Cancel
          </Button>
          <Button
            type="submit"
            variant={action === 'suspend' || action === 'remove' ? 'destructive' : 'default'}
            disabled={change.isPending || (action === 'remove' && typed !== company.name)}
          >
            {buttons[action]}
          </Button>
        </div>
      </form>
    </Dialog>
  )
}

function History({ name, lastId, lastResult }: { name: string; lastId?: number | string; lastResult?: string }) {
  const { data, error } = useQuery({
    // Loaded again as soon as the list shows a change.
    queryKey: ['operations', name, lastId, lastResult],
    queryFn: () => read(api.GET('/api/companies/{name}/operations', { params: { path: { name } } })),
    retry: false,
  })
  if (error) return <p role="alert">{error.message}</p>
  if (!data) return <p className="text-muted-foreground">Loading history…</p>
  return (
    <ol className="space-y-2 border-l pl-4" aria-label={`History of ${name}`}>
      {data.map((operation) => (
        <li key={operation.id} className="break-words">
          {new Date(operation.startedAt).toLocaleString()}: {describe(operation)}
          {operation.version && <span className="text-muted-foreground"> (version {operation.version})</span>}
          {operation.error && <p className="text-muted-foreground">{operation.error}</p>}
        </li>
      ))}
    </ol>
  )
}
