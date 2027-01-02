import { useQuery } from '@tanstack/react-query'
import { ExternalLink } from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Select } from '@/components/ui/select'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { formatDateTime, toNumber } from '@/lib/format'
import { Link } from '@/lib/router'

type PackageScoreInfo = components['schemas']['PackageScoreInfo']
type Pillar = 'security' | 'activity' | 'popularity' | 'quality'
type Scores = Pick<PackageScoreInfo, Pillar>
export type ScoreSort = '' | 'score' | Pillar

const PILLARS: { key: Pillar; label: string }[] = [
  { key: 'security', label: 'Security' },
  { key: 'activity', label: 'Activity' },
  { key: 'popularity', label: 'Popularity' },
  { key: 'quality', label: 'Quality' },
]

export function usePackageScoreSettings() {
  return useQuery({
    queryKey: ['package-scoring', 'settings'],
    staleTime: 60_000,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/package-scoring/settings')
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load package scoring settings'))
      }
      return data
    },
  })
}

export function ScoreSortSelect({ value, onChange }: { value: ScoreSort; onChange: (value: ScoreSort) => void }) {
  return (
    <Select aria-label="Sort by score" value={value} onChange={(e) => onChange(e.target.value as ScoreSort)}>
      <option value="">Default order</option>
      <option value="score">Lowest score first</option>
      {PILLARS.map((p) => (
        <option key={p.key} value={p.key}>
          Lowest {p.label.toLowerCase()} first
        </option>
      ))}
    </Select>
  )
}

function scoreClass(score: number | null): string {
  if (score === null) return 'border-muted-foreground/30 bg-muted text-muted-foreground'
  if (score >= 70) return 'border-emerald-300 bg-emerald-50 text-emerald-800'
  if (score >= 40) return 'border-amber-300 bg-amber-50 text-amber-800'
  return 'border-red-300 bg-red-50 text-red-800'
}

const read = (value: Scores[Pillar]) => (value === null || value === undefined ? null : toNumber(value))

function ScorePills({ scores }: { scores: Scores }) {
  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      {PILLARS.map((p) => {
        const score = read(scores[p.key])
        return (
          <Badge
            key={p.key}
            variant="outline"
            className={`gap-1 whitespace-nowrap ${scoreClass(score)}`}
            title={score === null ? `${p.label}: nothing public is known` : `${p.label}: ${score} of 100`}
          >
            <span className="font-normal">{p.label}</span> {score ?? '—'}
          </Badge>
        )
      })}
    </span>
  )
}

/** The four scores of a package. They open to show the reasons. */
export function PackageScores({ score }: { score?: PackageScoreInfo | null }) {
  if (!score) return <span className="text-xs text-muted-foreground">Not scored yet</span>
  const repository = score.sourceRepoUrl?.replace(/^https:\/\//, '').replace(/\.git$/, '')
  return (
    <details className="text-xs">
      <summary className="cursor-pointer" aria-label="Scores. Open for the reasons.">
        <ScorePills scores={score} />
      </summary>
      <div className="mt-2 max-w-md space-y-2 rounded-md border bg-muted/20 p-3">
        {score.status === 'NotFound' && (
          <p>Not on a public registry, so probably a private package. Only its security is scored.</p>
        )}
        {score.status === 'Error' && <p>The last lookup failed. The portal tries again by itself.</p>}
        {PILLARS.filter((p) => score.factors[p.key].length > 0).map((p) => (
          <div key={p.key}>
            <p className="font-medium">{p.label}</p>
            <ul className="list-inside list-disc text-muted-foreground">
              {score.factors[p.key].map((factor) => (
                <li key={factor}>{factor}</li>
              ))}
            </ul>
          </div>
        ))}
        <p className="flex flex-wrap gap-x-3 gap-y-1">
          {score.sourceRepoUrl && (
            <a href={score.sourceRepoUrl} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-primary hover:underline">
              Source code <ExternalLink className="h-3 w-3" />
            </a>
          )}
          {score.scorecardScore != null && repository && (
            <a
              href={`https://scorecard.dev/viewer/?uri=${encodeURIComponent(repository)}`}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-primary hover:underline"
            >
              OpenSSF Scorecard {toNumber(score.scorecardScore)} <ExternalLink className="h-3 w-3" />
            </a>
          )}
        </p>
        <p className="text-muted-foreground">Checked {formatDateTime(score.checkedAt)}</p>
      </div>
    </details>
  )
}

/** The scores of all packages of a project as one. Shows nothing while scoring is off. */
export function ProjectScores({ projectId, showWorst = false }: { projectId: string; showWorst?: boolean }) {
  const enabled = usePackageScoreSettings().data?.enabled === true
  const summary = useQuery({
    queryKey: ['projects', projectId, 'score-summary'],
    enabled,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/projects/{id}/score-summary', {
        params: { path: { id: projectId } },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load the package scores'))
      }
      return data
    },
  }).data
  if (!enabled || !summary?.enabled || toNumber(summary.totalPackages) === 0) return null

  return (
    <div className="space-y-1.5 text-xs text-muted-foreground">
      <div className="flex flex-wrap items-center gap-2">
        <ScorePills scores={summary} />
        <span title="The average of all scored packages. Security is never better than the health score of the project.">
          {toNumber(summary.scoredPackages)} / {toNumber(summary.totalPackages)} packages scored
        </span>
      </div>
      {showWorst && summary.worstPackages.length > 0 && (
        <p>
          Lowest scores of direct production packages:{' '}
          {summary.worstPackages.map((p, i) => (
            <span key={p.packageId}>
              {i > 0 && ', '}
              <span className="font-mono text-foreground">
                {p.name}@{p.version}
              </span>{' '}
              ({toNumber(p.overall)})
            </span>
          ))}
          .{' '}
          <Link to="/packages" className="text-primary hover:underline">
            All packages
          </Link>
        </p>
      )}
    </div>
  )
}
