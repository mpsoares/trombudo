import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Select } from '@/components/ui/select'
import { formatDateTime, toNumber } from '@/lib/format'
import { Link } from '@/lib/router'

type AssessmentStatus = NonNullable<components['schemas']['AssessmentStatus']>
type DependencyScope = components['schemas']['DependencyScope']
type DependencyScopeCounts = components['schemas']['DependencyScopeCounts']
type ProjectAssessment = components['schemas']['ProjectAssessment']
type ScanAssessmentInfo = components['schemas']['ScanAssessmentInfo']
type AssessmentHealth = components['schemas']['AssessmentHealth']
type ScopeBreakdown = components['schemas']['ScopeBreakdown']
type PackageHash = components['schemas']['PackageHash']

const STATUS_LABEL: Record<AssessmentStatus, string> = {
  Complete: 'Complete',
  Partial: 'Partial',
  Failed: 'Failed',
}

const VIEW_LABEL: Record<string, string> = {
  full: 'Full report',
  filtered: 'Filtered view',
  split: 'Split view',
}

/** What an incomplete assessment means for the numbers on screen, in one sentence the user can act on. */
export function incompleteMeaning(status: AssessmentStatus | null | undefined, reportView: string | null | undefined): string {
  if (status === 'Failed') {
    return 'The last assessment failed. The dependency list from the scan before it is kept, and no finding is closed because of it.'
  }
  if (status === 'Partial') {
    return 'The last assessment could not look at everything. Findings it did not list stay open and are marked unconfirmed until a complete assessment lands.'
  }
  if (reportView === 'filtered' || reportView === 'split') {
    return 'The last upload was a filtered or split view of the report, so findings it left out on purpose are not treated as fixed.'
  }
  return ''
}

/** Quiet unless something is wrong: a complete or never-reported assessment shows no badge. */
export function AssessmentBadge({
  status,
  reportView,
  incomplete,
}: {
  status?: AssessmentStatus | null
  reportView?: string | null
  incomplete: boolean
}) {
  if (!incomplete) return null
  const label = status === 'Failed' ? 'Assessment failed' : status === 'Partial' ? 'Partial assessment' : reportView === 'split' ? 'Split report' : 'Filtered report'
  return (
    <Badge
      variant="outline"
      className="gap-1 border-amber-300 bg-amber-50 text-amber-800"
      title={incompleteMeaning(status, reportView)}
    >
      {label}
    </Badge>
  )
}

/** Production is the default and shows nothing, so rows stay quiet until a package is dev, test or excluded. */
export function ScopeBadges({
  scope,
  isExcluded,
  excludedBy,
}: {
  scope?: DependencyScope | null
  isExcluded?: boolean
  excludedBy?: string | null
}) {
  if ((!scope || scope === 'Production') && !isExcluded) return null
  return (
    <>
      {scope === 'Dev' && (
        <Badge variant="outline" className="border-slate-300 bg-slate-100 text-slate-700" title="Used only to build or develop. It does not ship. Findings in it still count toward the health score and SLA.">
          Dev
        </Badge>
      )}
      {scope === 'Test' && (
        <Badge variant="outline" className="border-slate-300 bg-slate-100 text-slate-700" title="Used only by test projects. It does not ship. Findings in it count toward the health score and SLA only if the project includes test components.">
          Test
        </Badge>
      )}
      {isExcluded && (
        <Badge
          variant="outline"
          className="border-dashed border-slate-400 bg-background text-slate-600"
          title={`Excluded by the Tromba CLI${excludedBy ? ` (${excludedBy})` : ''}. The portal still checks it for new vulnerabilities.`}
        >
          Excluded
        </Badge>
      )}
    </>
  )
}

export function UnconfirmedBadge({ isUnconfirmed }: { isUnconfirmed?: boolean }) {
  if (!isUnconfirmed) return null
  return (
    <Badge
      variant="outline"
      className="border-amber-300 bg-amber-50 text-amber-800"
      title="The latest assessment was partial, failed or a filtered view and did not list this finding. It is kept open until a complete assessment confirms it is fixed."
    >
      Unconfirmed
    </Badge>
  )
}

/** Values the API accepts for `scope`. Several can be combined with commas. */
export const ONLY_NON_PRODUCTION = 'dev,test'

export function ScopeFilterSelect({ value, onChange }: { value: string; onChange: (value: string) => void }) {
  return (
    <Select aria-label="Filter by dependency scope" value={value} onChange={(e) => onChange(e.target.value)}>
      <option value="">All scopes</option>
      <option value="production">Production</option>
      <option value="dev">Dev only</option>
      <option value="test">Test only</option>
      <option value={ONLY_NON_PRODUCTION}>Dev and test</option>
    </Select>
  )
}

export function scopeLabel(scope?: DependencyScope | null): string {
  return scope === 'Dev' ? 'Dev' : scope === 'Test' ? 'Test' : 'Production'
}

function scopeSummary(counts: DependencyScopeCounts): string {
  const parts = [
    `${toNumber(counts.production)} production`,
    `${toNumber(counts.dev)} dev`,
    `${toNumber(counts.test)} test`,
  ]
  return parts.join(' · ')
}

function shortRevision(revision: string | null | undefined): string | null {
  return revision ? revision.slice(0, 10) : null
}

/** The assessment behind a project's current baseline, for the project detail page. */
export function ProjectAssessmentCard({ assessment }: { assessment?: ProjectAssessment | null }) {
  if (!assessment) return null
  const reported = assessment.status !== null || assessment.reportView !== null || assessment.assessmentId !== null
  const total = toNumber(assessment.dependencies.production) + toNumber(assessment.dependencies.dev) + toNumber(assessment.dependencies.test)
  const unconfirmed = toNumber(assessment.unconfirmedFindings)
  const filters = assessment.reportViewFilters ?? []
  const excluded = toNumber(assessment.dependencies.excluded)

  return (
    <section data-tour="project.assessment"
      aria-label="Assessment"
      className={`rounded-lg border p-4 ${assessment.incomplete ? 'border-amber-300 bg-amber-50/60' : 'bg-card'}`}
    >
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="text-sm font-semibold">Assessment</h3>
        {assessment.status && (
          <Badge variant="outline" className={assessment.status === 'Complete' ? 'border-emerald-300 bg-emerald-50 text-emerald-800' : 'border-amber-300 bg-amber-50 text-amber-800'}>
            {STATUS_LABEL[assessment.status]}
          </Badge>
        )}
        {assessment.reportView && <Badge variant="outline">{VIEW_LABEL[assessment.reportView] ?? assessment.reportView}</Badge>}
        {!reported && <span className="text-xs text-muted-foreground">The CLI has not reported an assessment status for this project.</span>}
      </div>

      {assessment.incomplete && (
        <p className="mt-2 text-sm text-amber-900">
          {incompleteMeaning(assessment.status, assessment.reportView)}
          {unconfirmed > 0 && ` ${unconfirmed} finding${unconfirmed === 1 ? ' is' : 's are'} currently unconfirmed.`}
        </p>
      )}

      <dl className="mt-3 grid gap-x-6 gap-y-2 text-sm sm:grid-cols-2 lg:grid-cols-4">
        {assessment.assessedAt && (
          <div>
            <dt className="text-xs text-muted-foreground">Last assessed</dt>
            <dd>{formatDateTime(assessment.assessedAt)}</dd>
          </div>
        )}
        {assessment.assessmentId && (
          <div>
            <dt className="text-xs text-muted-foreground">Assessment id</dt>
            <dd className="break-all font-mono text-xs">{assessment.assessmentId}</dd>
          </div>
        )}
        {assessment.sourceRevision && (
          <div>
            <dt className="text-xs text-muted-foreground">Source revision</dt>
            <dd className="font-mono text-xs" title={assessment.sourceRevision}>{shortRevision(assessment.sourceRevision)}</dd>
          </div>
        )}
        {assessment.reportViewTotal !== null && assessment.reportViewVisible !== null && (
          <div>
            <dt className="text-xs text-muted-foreground">Findings in the report</dt>
            <dd>
              {toNumber(assessment.reportViewVisible)} of {toNumber(assessment.reportViewTotal)} shown
            </dd>
          </div>
        )}
        {assessment.reportViewSplitKey && (
          <div>
            <dt className="text-xs text-muted-foreground">Split by</dt>
            <dd>{assessment.reportViewSplitKey}</dd>
          </div>
        )}
        {filters.length > 0 && (
          <div className="sm:col-span-2">
            <dt className="text-xs text-muted-foreground">Report filters</dt>
            <dd className="font-mono text-xs">{filters.join(', ')}</dd>
          </div>
        )}
        <div>
          <dt className="text-xs text-muted-foreground">Dependencies by scope</dt>
          <dd title="Information only: a scope does not change what counts. Findings used only by test or dev-only components leave the health score and SLA, unless the project includes them.">
            {total === 0 ? 'None' : scopeSummary(assessment.dependencies)}
            {excluded > 0 && ` · ${excluded} excluded`}
          </dd>
        </div>
      </dl>
    </section>
  )
}

/** A scan's own assessment line, for the scan history. */
export function ScanAssessmentLine({ assessment }: { assessment?: ScanAssessmentInfo | null }) {
  if (!assessment) return null
  const revision = shortRevision(assessment.sourceRevision)
  return (
    <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
      {assessment.status && (
        <Badge variant="outline" className={assessment.incomplete ? 'border-amber-300 bg-amber-50 text-amber-800' : 'border-emerald-300 bg-emerald-50 text-emerald-800'}>
          {STATUS_LABEL[assessment.status]}
        </Badge>
      )}
      {assessment.reportView && assessment.reportView !== 'full' && (
        <Badge variant="outline" className="border-amber-300 bg-amber-50 text-amber-800">
          {VIEW_LABEL[assessment.reportView] ?? assessment.reportView}
        </Badge>
      )}
      {assessment.assessmentId && <span className="font-mono">{assessment.assessmentId}</span>}
      {revision && <span className="font-mono" title={assessment.sourceRevision ?? undefined}>@{revision}</span>}
    </div>
  )
}

/** Lockfile integrity digests, shortened, with the full value on hover. */
export function HashList({ hashes }: { hashes?: PackageHash[] | null }) {
  if (!hashes || hashes.length === 0) return <span className="text-muted-foreground">-</span>
  return (
    <ul className="space-y-0.5">
      {hashes.map((h) => (
        <li key={`${h.algorithm}:${h.content}`} className="font-mono text-xs" title={`${h.algorithm}:${h.content}`}>
          {h.algorithm} <span className="text-muted-foreground">{h.content.slice(0, 12)}…</span>
        </li>
      ))}
    </ul>
  )
}

/** Dashboard card: which projects the numbers cannot be fully trusted for. */
export function AssessmentHealthCard({ health }: { health?: AssessmentHealth | null }) {
  if (!health) return null
  const incomplete = toNumber(health.incompleteProjects)
  const unconfirmed = toNumber(health.unconfirmedFindings)
  const notReported = toNumber(health.notReported)
  const reported =
    toNumber(health.complete) + toNumber(health.partial) + toNumber(health.failed) + toNumber(health.filteredView)
  const rows: Array<[string, number]> = [
    ['Complete', toNumber(health.complete)],
    ['Partial', toNumber(health.partial)],
    ['Failed', toNumber(health.failed)],
    ['Filtered or split view', toNumber(health.filteredView)],
    ['Not reported', notReported],
  ]
  return (
    <div className="space-y-3" aria-label="Assessment health">
      <p className="text-sm text-muted-foreground">
        {reported === 0
          ? 'No project has reported an assessment status, so nobody can tell how complete the numbers are.'
          : incomplete === 0
          ? 'Every project that reported an assessment status was assessed completely.'
          : `${incomplete} project${incomplete === 1 ? '' : 's'} could look cleaner than ${incomplete === 1 ? 'it is' : 'they are'}. ${unconfirmed} finding${unconfirmed === 1 ? ' is' : 's are'} held open as unconfirmed.`}
        {reported > 0 && notReported > 0 &&
          ` ${notReported} project${notReported === 1 ? ' has' : 's have'} not reported a status, so ${notReported === 1 ? 'its' : 'their'} completeness is unknown.`}
      </p>
      <ul className="grid grid-cols-2 gap-2 text-sm sm:grid-cols-5">
        {rows.map(([label, count]) => (
          <li key={label} className="rounded border bg-muted/30 px-2 py-1">
            <p className="text-xs text-muted-foreground">{label}</p>
            <p className="font-semibold">{count}</p>
          </li>
        ))}
      </ul>
      {health.incomplete.length > 0 && (
        <ul className="divide-y rounded border text-sm">
          {health.incomplete.map((item) => (
            <li key={item.projectId} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
              <Link className="font-medium text-primary underline-offset-2 hover:underline" to={`/projects/${item.projectId}`}>
                {item.projectName}
              </Link>
              <span className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                <AssessmentBadge status={item.status} reportView={item.reportView} incomplete />
                {toNumber(item.unconfirmedFindings) > 0 && <span>{toNumber(item.unconfirmedFindings)} unconfirmed</span>}
                {item.assessedAt && <span>{formatDateTime(item.assessedAt)}</span>}
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

/** Dashboard card: where dependencies and open findings sit. Information only. */
export function ScopeBreakdownCard({ scope }: { scope?: ScopeBreakdown | null }) {
  if (!scope) return null
  const rows: Array<[string, DependencyScopeCounts]> = [
    ['Dependencies', scope.dependencies],
    ['Open findings', scope.openFindings],
  ]
  return (
    <div className="space-y-3" aria-label="Production versus dev and test">
      <p className="text-sm text-muted-foreground">
        Information only. Like the rest of the dashboard, open findings leave out those used only by test or dev-only components, unless the project includes them.
      </p>
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left text-xs text-muted-foreground">
              <th className="py-1 pr-4 font-normal" />
              <th className="py-1 pr-4 font-normal">Production</th>
              <th className="py-1 pr-4 font-normal">Dev</th>
              <th className="py-1 pr-4 font-normal">Test</th>
              <th className="py-1 font-normal">Excluded</th>
            </tr>
          </thead>
          <tbody>
            {rows.map(([label, counts]) => (
              <tr key={label} className="border-t">
                <th scope="row" className="py-1.5 pr-4 text-left font-medium">{label}</th>
                <td className="py-1.5 pr-4">{toNumber(counts.production)}</td>
                <td className="py-1.5 pr-4">{toNumber(counts.dev)}</td>
                <td className="py-1.5 pr-4">{toNumber(counts.test)}</td>
                <td className="py-1.5">{toNumber(counts.excluded)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}
