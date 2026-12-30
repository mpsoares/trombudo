import type { ReactNode } from 'react'
import type { components } from '@/api/schema'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { findRepository } from './github-settings'

type Connection = components['schemas']['GitHubConnectionTest']

export function Notice({ kind, children }: { kind: 'ok' | 'warn' | 'err'; children: ReactNode }) {
  const style = {
    ok: 'border-emerald-200 bg-emerald-50 text-emerald-800',
    warn: 'border-amber-300 bg-amber-50 text-amber-950',
    err: 'border-destructive/30 bg-destructive/5 text-destructive',
  }[kind]
  return (
    <div role={kind === 'err' ? 'alert' : 'status'} className={`rounded-md border p-3 text-xs [overflow-wrap:anywhere] ${style}`}>
      {children}
    </div>
  )
}

/** Offers the repositories of the installation. The numeric ID can be typed when GitHub did not list them all. */
export function RepositoryField({ id, label, empty, value, saved, connection, onChange }: {
  id: string
  label: string
  empty: string
  value: string
  saved: { repositoryId?: number | string | null; repository?: string | null }
  connection?: Connection
  onChange: (value: string) => void
}) {
  const repositories = connection?.repositories
  const known = findRepository(repositories, value)
  const savedId = saved.repositoryId == null ? '' : String(saved.repositoryId)
  const complete = connection?.repositoriesComplete !== false
  return (
    <div className="space-y-1.5">
      <label htmlFor={id} className="text-sm font-medium">{label}</label>
      <Select id={id} value={value} onChange={(e) => onChange(e.target.value)}>
        <option value="">{empty}</option>
        {value && !known && (
          <option value={value}>{value === savedId && saved.repository ? saved.repository : `Repository ${value}`}</option>
        )}
        {repositories?.map((repository) => (
          <option key={repository.id} value={String(repository.id)} disabled={repository.blockedReason != null && String(repository.id) !== value}>
            {repository.name} ({repository.blockedReason ? repository.blockedReason : repository.visibility})
          </option>
        ))}
      </Select>
      {!complete && (
        <Input
          aria-label={`${label}, numeric ID`}
          inputMode="numeric"
          value={value}
          onChange={(e) => onChange(e.target.value)}
          placeholder="Not in the list? Enter the numeric repository ID"
          className="h-8 text-xs"
        />
      )}
    </div>
  )
}

const SAMPLES = {
  issues: {
    label: 'Allow issues in this public repository',
    risk: 'Everyone on the internet can read these issues. An issue about a finding that is not fixed yet tells attackers which vulnerable package you use.',
    lines: [
      '[Tromba] CVE-2021-44228 in log4j-core@2.14.1',
      'Package: maven: log4j-core@2.14.1',
      'Advisory: CVE-2021-44228, with links to public databases',
      'Fix: update to 2.17.1',
      'For a watchlist advisory: advisory ID, vendor and product',
      'For a confirmed AI finding: severity, category, file and line numbers',
    ],
  },
  comments: {
    label: 'Allow pull request comments in this public repository',
    risk: 'Everyone on the internet can read these comments, also while the reviewed weakness is not fixed.',
    lines: ['Number of findings and how much of the change was reviewed', 'High · CodeSecurity · src/Auth.cs:42-44'],
  },
}

/** Consent for one kind of text in one public repository. The Admin sees what becomes public before agreeing. */
export function PublicConsent({ kind, repository, isPublic, checked, onChange }: {
  kind: keyof typeof SAMPLES
  repository: string
  /** False when the visibility is not known here. The portal still checks it before every write. */
  isPublic: boolean
  checked: boolean
  onChange: (checked: boolean) => void
}) {
  const { label, risk, lines } = SAMPLES[kind]
  return (
    <div className="space-y-2 rounded-md border border-amber-300 bg-amber-50 p-3 text-xs text-amber-950 [overflow-wrap:anywhere]">
      <p>
        <strong>{isPublic ? `${repository} is public.` : `Is ${repository} public? Then you must allow this.`}</strong> {risk}
      </p>
      <p>{isPublic ? 'These fields become public:' : 'In a public repository these fields become public:'}</p>
      <ul className="list-disc space-y-0.5 pl-4 font-mono">{lines.map((line) => <li key={line}>{line}</li>)}</ul>
      <p>Project names, deadlines, notes, code and portal addresses are left out.</p>
      <label className="flex cursor-pointer items-center gap-2 font-medium">
        <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} className="h-4 w-4 rounded border-input" />
        {label}
      </label>
    </div>
  )
}
