import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { api, read, type Company, type Operation } from '@/api/client'
import { Button } from '@/components/button'
import { Dialog } from '@/components/dialog'

const words: Record<Operation['action'], { running: string; done: string; failed: string }> = {
  Create: { running: 'Being created', done: 'Created', failed: 'Creating' },
  Suspend: { running: 'Being suspended', done: 'Suspended', failed: 'Suspending' },
  Resume: { running: 'Being resumed', done: 'Resumed', failed: 'Resuming' },
}

export function describe({ action, result }: Operation) {
  if (result === 'Running') return words[action].running
  if (result === 'Succeeded') return words[action].done
  return `${words[action].failed} ${result === 'Failed' ? 'failed' : 'was interrupted, because the tool stopped'}`
}

export const isRunning = (company: Company) => company.lastOperation?.result === 'Running'
export const hasFailed = (company: Company) => ['Failed', 'Interrupted'].includes(company.lastOperation?.result ?? '')

export function CompanyActions({ company, onFinish }: { company: Company; onFinish: () => void }) {
  const [asking, setAsking] = useState<'suspend' | 'resume'>()
  const [showHistory, setShowHistory] = useState(false)
  const last = company.lastOperation
  const again = hasFailed(company) ? last?.action : undefined
  const settled = company.state === 'Running' || company.state === 'NotReady' || company.state === 'Suspended'

  return (
    <div className="space-y-3 text-sm sm:col-span-3">
      {last && hasFailed(company) && (
        <div role="status" className="rounded-md border border-destructive p-3 break-words">
          <p className="font-medium">{describe(last)}.</p>
          {last.error && <p>{last.error}</p>}
        </div>
      )}
      <div className="flex flex-wrap gap-2">
        {again === 'Create' && (
          <Button size="sm" onClick={onFinish}>
            Finish creating
          </Button>
        )}
        {settled && !isRunning(company) && again !== 'Create' && (
          <>
            {(company.state !== 'Suspended' || again === 'Suspend') && (
              <Button size="sm" variant="outline" onClick={() => setAsking('suspend')}>
                Suspend
              </Button>
            )}
            {(company.state === 'Suspended' || again === 'Resume') && (
              <Button size="sm" variant="outline" onClick={() => setAsking('resume')}>
                Resume
              </Button>
            )}
          </>
        )}
        {last && (
          <Button size="sm" variant="ghost" aria-expanded={showHistory} onClick={() => setShowHistory(!showHistory)}>
            {showHistory ? 'Hide history' : 'Show history'}
          </Button>
        )}
      </div>
      {showHistory && <History name={company.name} lastId={last?.id} lastResult={last?.result} />}
      {asking && <ConfirmDialog company={company} action={asking} onClose={() => setAsking(undefined)} />}
    </div>
  )
}

function ConfirmDialog({ company, action, onClose }: { company: Company; action: 'suspend' | 'resume'; onClose: () => void }) {
  const client = useQueryClient()
  const change = useMutation({
    mutationFn: () => {
      const options = { params: { path: { name: company.name } } }
      return read(action === 'suspend' ? api.POST('/api/companies/{name}/suspend', options) : api.POST('/api/companies/{name}/resume', options))
    },
    onSuccess: onClose,
    onSettled: () => client.invalidateQueries(),
  })
  const title = `${action === 'suspend' ? 'Suspend' : 'Resume'} ${company.name}?`
  return (
    <Dialog title={title} onClose={onClose}>
      <p className="text-sm">
        {action === 'suspend'
          ? 'Nobody of this company can sign in, and its pipelines cannot reach the portal, until you resume it. The data stays.'
          : 'The portal of this company starts again with the version it had. People can sign in and pipelines can upload.'}
      </p>
      {change.error && (
        <p role="alert" className="rounded-md border border-destructive p-3 text-sm break-words">
          {change.error.message}
        </p>
      )}
      <div className="flex justify-end gap-2">
        <Button variant="outline" onClick={onClose} disabled={change.isPending}>
          Cancel
        </Button>
        <Button variant={action === 'suspend' ? 'destructive' : 'default'} onClick={() => change.mutate()} disabled={change.isPending}>
          {action === 'suspend' ? 'Suspend' : 'Resume'}
        </Button>
      </div>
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
