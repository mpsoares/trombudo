import { useQuery } from '@tanstack/react-query'
import { api, type CompaniesResponse, type Company } from '@/api/client'
import { Badge, type BadgeProps } from '@/components/badge'
import { Button } from '@/components/button'

const REFRESH_MS = 15_000

const states: Record<Company['state'], { label: string; variant: BadgeProps['variant']; hint?: string }> = {
  Running: { label: 'Running', variant: 'secondary' },
  NotReady: { label: 'Not ready', variant: 'destructive', hint: 'The portal is starting, being updated or failing.' },
  Suspended: { label: 'Suspended', variant: 'outline', hint: 'The API is stopped. The data stays.' },
  Incomplete: { label: 'Incomplete', variant: 'destructive', hint: 'The API or the web part of the portal is missing.' },
  Removing: { label: 'Being removed', variant: 'outline' },
  NoAccess: {
    label: 'No access',
    variant: 'destructive',
    hint: 'The portal is not installed here yet, or it was installed with operatorAccess switched off.',
  },
  Unreachable: { label: 'Could not be read', variant: 'destructive', hint: 'The cluster did not answer. The next refresh tries again.' },
}

const versions: Record<Company['versionStatus'], string | null> = {
  Current: null,
  Behind: 'behind this tool',
  Ahead: 'newer than this tool',
  Unknown: 'cannot be compared',
}

export function CompaniesPage() {
  const { data, error, isPending, isFetching, dataUpdatedAt, refetch } = useQuery({
    queryKey: ['companies'],
    queryFn: async () => {
      const { data, response } = await api.GET('/api/companies').catch(() => {
        throw new Error('The tool did not answer. Check that kubectl port-forward is still running.')
      })
      if (!data) throw new Error(`The tool answered with an error (${response.status}). Its log says more.`)
      return data
    },
    refetchInterval: REFRESH_MS,
    retry: false,
  })

  return (
    <div className="mx-auto max-w-6xl space-y-6 p-4 sm:p-8">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-4">
          <img src="/brand/tromba-logo.svg" alt="Tromba" className="h-8 w-auto" />
          <h1 className="text-xl font-semibold">Companies</h1>
        </div>
        <div className="flex items-center gap-3 text-sm text-muted-foreground">
          {dataUpdatedAt > 0 && <span>Updated {new Date(dataUpdatedAt).toLocaleTimeString()}</span>}
          <Button variant="outline" size="sm" onClick={() => refetch()} disabled={isFetching}>
            Refresh
          </Button>
        </div>
      </header>

      {error && (
        <p role="alert" className="rounded-md border border-destructive p-3 text-sm">
          The companies could not be loaded. {error.message}
          {data && ' What you see below is from the last successful refresh.'}
        </p>
      )}
      {isPending && <p className="text-sm text-muted-foreground">Loading companies…</p>}
      {data && <Companies {...data} />}
    </div>
  )
}

function Companies({ companies, portalVersion, canCompareVersions }: CompaniesResponse) {
  const count = (test: (c: Company) => boolean) => companies.filter(test).length
  const attention = count((c) => states[c.state].variant === 'destructive' || c.problems.length > 0)
  const behind = count((c) => c.versionStatus === 'Behind')

  if (companies.length === 0) {
    return (
      <p className="rounded-md border p-6 text-sm text-muted-foreground">
        No companies yet. The install guide describes how to add one. Its namespace has to start with <code>company-</code>.
      </p>
    )
  }

  return (
    <>
      <p className="text-sm text-muted-foreground">
        {companies.length} {companies.length === 1 ? 'company' : 'companies'}, {attention} to look at.{' '}
        {canCompareVersions
          ? `${behind} behind version ${portalVersion} of this tool.`
          : `Versions cannot be compared, because this tool has the version ${portalVersion} and not a full release such as 1.4.0.`}
      </p>
      <ul className="divide-y rounded-md border">
        {companies.map((company) => (
          <CompanyRow key={company.namespace} company={company} />
        ))}
      </ul>
    </>
  )
}

function CompanyRow({ company }: { company: Company }) {
  const state = states[company.state]
  const versionNote = company.version && versions[company.versionStatus]

  return (
    <li className="grid gap-x-6 gap-y-2 p-4 sm:grid-cols-[minmax(0,2fr)_minmax(0,1.5fr)_minmax(0,1.5fr)]">
      <div className="min-w-0">
        <h2 className="font-medium break-words">{company.name}</h2>
        {company.address && (
          <a href={company.address} target="_blank" rel="noreferrer" className="text-sm break-all underline underline-offset-2">
            {company.address.replace('https://', '')}
          </a>
        )}
      </div>
      <div className="space-y-1 text-sm">
        <div className="flex flex-wrap gap-2">
          <Badge variant={state.variant}>{state.label}</Badge>
          {company.maintenance && <Badge variant="outline">Maintenance pod on</Badge>}
        </div>
        {state.hint && <p className="text-muted-foreground">{state.hint}</p>}
      </div>
      <div className="text-sm">
        <p>
          {company.version ? `Version ${company.version}` : 'Version unknown'}
          {versionNote && <span className="text-muted-foreground"> ({versionNote})</span>}
        </p>
        {company.createdAt && (
          <p className="text-muted-foreground">Added {new Date(company.createdAt).toLocaleDateString()}</p>
        )}
      </div>
      {company.problems.length > 0 && (
        <ul className="list-disc space-y-1 pl-5 text-sm break-words sm:col-span-3" aria-label={`Problems of ${company.name}`}>
          {company.problems.map((problem) => (
            <li key={problem}>{problem}</li>
          ))}
        </ul>
      )}
    </li>
  )
}
