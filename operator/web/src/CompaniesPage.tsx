import { useQuery } from '@tanstack/react-query'
import { useState, useContext } from 'react'
import { FleetPause } from '@/FleetPause'
import { PolicyEditor } from '@/PolicyEditor'
import { Owner } from '@/Access'
import { Rollouts } from '@/Rollouts'
import { FleetDashboard, Observation } from '@/FleetDashboard'
import { matches, type FleetFilter } from './fleet'
import { api, read, type CompaniesResponse, type Company } from '@/api/client'
import { Badge, type BadgeProps } from '@/components/badge'
import { Button } from '@/components/button'
import { Backups } from '@/Backups'
import { CompanyActions, describe, isRunning } from '@/CompanyActions'
import { CreateCompanyDialog } from '@/CreateCompanyDialog'

const REFRESH_MS = 15_000
const REFRESH_WHILE_RUNNING_MS = 3_000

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

export function CompaniesPage({ staged = false }: { staged?: boolean }) {
  const { data, error, isPending, isFetching, dataUpdatedAt, refetch } = useQuery({
    queryKey: ['companies'],
    queryFn: () => read(api.GET('/api/companies')),
    refetchInterval: ({ state }) => (state.data?.companies.some(isRunning) ? REFRESH_WHILE_RUNNING_MS : REFRESH_MS),
    retry: false,
  })
  // An empty name adds a new company. Any other finishes one that was started.
  const [creating, setCreating] = useState<string>()
  const management = data?.management
  const owner = useContext(Owner)

  return (
    <div className="mx-auto max-w-6xl space-y-6 p-4 sm:p-8">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-4">
          <img src="/brand/tromba-logo.svg" alt="Tromba" className="h-8 w-auto" />
          <h1 className="text-xl font-semibold">Companies</h1>
        </div>
        <div className="flex items-center gap-3 text-sm text-muted-foreground">
          <Observation at={dataUpdatedAt} failed={!!error} />
          <Button variant="outline" size="sm" onClick={() => refetch()} disabled={isFetching}>
            Refresh
          </Button>
          {owner && management && (
            <Button size="sm" onClick={() => setCreating('')} disabled={!!management.problem}>
              Add company
            </Button>
          )}
        </div>
      </header>

      {error && (
        <p role="alert" className="rounded-md border border-destructive p-3 text-sm">
          The companies could not be loaded. {error.message}
          {data && ' What you see below is from the last successful refresh.'}
        </p>
      )}
      {management?.problem && (
        <p role="alert" className="rounded-md border border-destructive p-3 text-sm break-words">
          Companies cannot be changed at the moment. {management.problem}
        </p>
      )}
      {isPending && <p className="text-sm text-muted-foreground">Loading companies…</p>}
      {owner && data && !error && <FleetPause companies={data.companies} />}
      {staged && data && management && !management.problem && !error && <Rollouts companies={data.companies} />}
      {data && <Companies {...data} onFinish={setCreating} />}
      {!!data?.removedWithBackups?.length && (
        <section className="space-y-3">
          <h2 className="text-lg font-semibold">Backups of removed companies</h2>
          <p className="text-sm text-muted-foreground">They hold all data of these companies. A new company cannot get one of these names.</p>
          <ul className="divide-y rounded-md border text-sm">
            {data.removedWithBackups.map((name) => (
              <li key={name} className="space-y-2 p-4">
                <h3 className="font-medium">{name}</h3>
                <Backups name={name} />
              </li>
            ))}
          </ul>
        </section>
      )}
      {creating !== undefined && (
        <CreateCompanyDialog domain={management?.domain} unfinished={creating || undefined} onClose={() => setCreating(undefined)} />
      )}
    </div>
  )
}

type OnFinish = (name: string) => void

function Companies({ companies, portalVersion, canCompareVersions, management, onFinish }: CompaniesResponse & { onFinish: OnFinish }) {
  const [filter, select] = useState<FleetFilter>('All')
  const visible = companies.filter((c) => matches(c, filter))

  if (companies.length === 0) {
    return (
      <p className="rounded-md border p-6 text-sm text-muted-foreground">
        {management ? (
          'No companies yet. Add the first one with the button above.'
        ) : (
          <>
            No companies yet. The install guide describes how to add one. Its namespace has to start with <code>company-</code>.
          </>
        )}
      </p>
    )
  }

  return (
    <>
      <FleetDashboard companies={companies} filter={filter} select={select}
        version={canCompareVersions ? portalVersion : undefined} history={!!management && !management.problem} />
      {!canCompareVersions && <p className="text-sm text-muted-foreground">
        {companies[0]?.namespace === 'compose'
          ? companies[0].policy ? 'Docker Compose · Managed' : 'Docker Compose · Read-only'
          : `Version comparison unavailable for ${portalVersion}.`}
      </p>}
      {!visible.length && <p role="status">No companies match this filter.</p>}
      <ul className="divide-y rounded-md border">
        {visible.map((company) => (
          <CompanyRow key={company.namespace} company={company} management={management} portalVersion={portalVersion} onFinish={onFinish} />
        ))}
      </ul>
    </>
  )
}

function CompanyRow({
  company,
  management,
  portalVersion,
  onFinish,
}: {
  company: Company
  management: CompaniesResponse['management']
  portalVersion: string
  onFinish: OnFinish
}) {
  // While the tool works on it, a missing or starting pod is no fault.
  const state = isRunning(company)
    ? { label: describe(company.lastOperation!), variant: 'outline' as const, hint: 'This page follows it.' }
    : states[company.state]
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
      {company.policy && <PolicyEditor key={company.policy.desired?.revision ?? 0} company={company} />}
      {company.problems.length > 0 && (
        <ul className="list-disc space-y-1 pl-5 text-sm break-words sm:col-span-3" aria-label={`Problems of ${company.name}`}>
          {company.problems.map((problem) => (
            <li key={problem}>{problem}</li>
          ))}
        </ul>
      )}
      {management && (
        <CompanyActions
          company={company}
          manage={!management.problem}
          portalVersion={portalVersion}
          onFinish={() => onFinish(company.name)}
        />
      )}
    </li>
  )
}
