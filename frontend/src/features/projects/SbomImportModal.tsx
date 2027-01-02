import { useEffect, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, Boxes, CheckCircle2, FileUp, Info } from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { toNumber } from '@/lib/format'
import { Link } from '@/lib/router'
import { uploadProjectSbom, type SbomImportResponse } from '@/features/projects/sbom-import-api'

type ProjectDetailResponse = components['schemas']['ProjectDetailResponse']

const CUSTOM_BRANCH_VALUE = '__custom__'

const CLI_REPLACE_WARNING =
  'This replaces the inventory last reported by the Tromba CLI. CLI-only data (license evidence, curation, reachability for other commits) is dropped for this baseline; vulnerability findings are re-matched by the portal and license findings are not re-evaluated.'

function formatSkipReason(reason: string): string {
  if (reason === 'noPurl') return 'Missing purl'
  if (reason === 'invalidPurl') return 'Invalid purl'
  if (reason === 'noVersion') return 'Missing version'
  if (reason === 'tooLong') return 'Identifier too long'
  if (reason.startsWith('unsupportedType:')) {
    return `Unsupported type (${reason.slice('unsupportedType:'.length)})`
  }
  return reason
}

export function SbomImportResultSummary({
  result,
  onDone,
  onViewDependencies,
}: {
  result: SbomImportResponse
  onDone: () => void
  onViewDependencies?: () => void
}) {
  const skippedEntries = Object.entries(result.counts.skipped ?? {}).filter(([, v]) => toNumber(v) > 0)

  return (
    <div className="space-y-4">
      <div className="flex items-start gap-2.5 rounded-md border border-emerald-200 bg-emerald-50/70 p-3 text-xs text-emerald-900">
        <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-700" />
        <div className="space-y-1">
          <p className="font-semibold">
            SBOM imported into <span className="font-mono">{result.branch}</span> @{' '}
            <span className="font-mono">{result.commitSha.slice(0, 12)}</span>
          </p>
          <p className="text-emerald-800">
            {result.format.format} {result.format.specVersion}
            {result.format.generator ? ` · ${result.format.generator}` : ''}
            {result.format.fileName ? ` · ${result.format.fileName}` : ''} · SHA-256{' '}
            <span className="font-mono">{result.format.sha256.slice(0, 12)}</span>
          </p>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
        <div className="rounded-md border bg-muted/30 p-2.5 text-center">
          <p className="text-[11px] text-muted-foreground">Imported</p>
          <p className="mt-0.5 text-lg font-semibold">{toNumber(result.counts.imported)}</p>
        </div>
        <div className="rounded-md border bg-muted/30 p-2.5 text-center">
          <p className="text-[11px] text-muted-foreground">Direct / Transitive</p>
          <p className="mt-0.5 text-sm font-semibold">
            {toNumber(result.counts.direct)} / {toNumber(result.counts.transitive)}
          </p>
        </div>
        <div className="rounded-md border bg-muted/30 p-2.5 text-center">
          <p className="text-[11px] text-muted-foreground">Duplicates</p>
          <p className="mt-0.5 text-lg font-semibold">{toNumber(result.counts.duplicates)}</p>
        </div>
        <div className="rounded-md border bg-muted/30 p-2.5 text-center">
          <p className="text-[11px] text-muted-foreground">Resolved Findings</p>
          <p className="mt-0.5 text-lg font-semibold">{toNumber(result.resolvedFindings)}</p>
        </div>
      </div>

      {skippedEntries.length > 0 && (
        <div className="space-y-1.5 rounded-md border p-3 text-xs">
          <p className="font-medium text-foreground">Skipped components</p>
          <div className="flex flex-wrap gap-1.5">
            {skippedEntries.map(([reason, count]) => (
              <Badge key={reason} variant="secondary" className="text-[11px]">
                {formatSkipReason(reason)}: {toNumber(count)}
              </Badge>
            ))}
          </div>
        </div>
      )}

      {result.baselineMoved && (
        <div className="flex items-center gap-2 rounded-md border bg-muted/30 px-3 py-2 text-xs">
          <Info className="h-4 w-4 shrink-0 text-primary" />
          <span>
            {result.vulnerabilityMatchQueued
              ? 'Vulnerability match queued (ActiveScan will match this inventory against OSV, KEV, and EPSS).'
              : 'The vulnerability match was not queued (ActiveScan disabled or busy); findings appear after the next scheduled ActiveScan run.'}
          </span>
        </div>
      )}

      {result.warnings.length > 0 && (
        <div className="space-y-1.5 rounded-md border border-amber-200 bg-amber-50/70 p-3 text-xs text-amber-950">
          <p className="font-medium">Warnings ({result.warnings.length})</p>
          <ul className="list-disc space-y-1 pl-4">
            {result.warnings.map((warning, idx) => (
              <li key={idx}>{warning}</li>
            ))}
          </ul>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-end gap-2 pt-2">
        {onViewDependencies ? (
          <Button type="button" variant="outline" onClick={onViewDependencies}>
            <Boxes className="mr-1.5 h-4 w-4" />
            View Dependencies
          </Button>
        ) : (
          <Link
            to={`/projects/${result.projectId}?tab=dependencies`}
            onClick={onDone}
            className="inline-flex h-9 items-center gap-1.5 rounded-md border bg-background px-3 text-xs font-medium hover:bg-accent hover:text-accent-foreground"
          >
            <Boxes className="h-4 w-4" />
            View Dependencies
          </Link>
        )}
        <Button type="button" onClick={onDone}>
          Done
        </Button>
      </div>
    </div>
  )
}

interface SbomImportModalProps {
  open: boolean
  project: ProjectDetailResponse
  onClose: () => void
  onViewDependencies?: () => void
}

export function SbomImportModal({
  open,
  project,
  onClose,
  onViewDependencies,
}: SbomImportModalProps) {
  const queryClient = useQueryClient()
  const protectedBranches = project.protectedBranches?.length
    ? project.protectedBranches
    : [project.defaultBranch]

  const [file, setFile] = useState<File | null>(null)
  const [branchChoice, setBranchChoice] = useState(project.defaultBranch)
  const [customBranch, setCustomBranch] = useState('')
  const [commitSha, setCommitSha] = useState('')
  const [confirmedCliReplace, setConfirmedCliReplace] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [result, setResult] = useState<SbomImportResponse | null>(null)

  const isCliBaseline = project.latestScan?.source === 'CI'

  useEffect(() => {
    if (!open) return
    setFile(null)
    setBranchChoice(project.defaultBranch)
    setCustomBranch('')
    setCommitSha('')
    setConfirmedCliReplace(false)
    setErrorMsg(null)
    setResult(null)
  }, [open, project.defaultBranch, project.id])

  const effectiveBranch =
    branchChoice === CUSTOM_BRANCH_VALUE ? customBranch.trim() : branchChoice

  const importMutation = useMutation({
    mutationFn: async () => {
      if (!file) {
        throw new Error('Select a CycloneDX or SPDX JSON SBOM file.')
      }
      return uploadProjectSbom(project.id, {
        file,
        branch: effectiveBranch || project.defaultBranch,
        commitSha: commitSha.trim() || undefined,
      })
    },
    onSuccess: (data) => {
      setResult(data)
      setErrorMsg(null)
      void queryClient.invalidateQueries({ queryKey: ['projects', project.id] })
      void queryClient.invalidateQueries({ queryKey: ['projects', project.id, 'scans'] })
      void queryClient.invalidateQueries({ queryKey: ['projects', project.id, 'dependencies'] })
      void queryClient.invalidateQueries({ queryKey: ['projects', project.id, 'findings'] })
      void queryClient.invalidateQueries({ queryKey: ['projects'] })
    },
    onError: (err) => {
      setErrorMsg(err instanceof Error ? err.message : 'SBOM import failed')
    },
  })

  const canSubmit =
    Boolean(file) &&
    !importMutation.isPending &&
    (!isCliBaseline || confirmedCliReplace) &&
    (branchChoice !== CUSTOM_BRANCH_VALUE || customBranch.trim().length > 0)

  return (
    <Dialog
      open={open}
      onClose={onClose}
      title={result ? `SBOM Import Complete · ${project.name}` : `Import SBOM · ${project.name}`}
      description="Upload a CycloneDX 1.4–1.6 or SPDX 2.2, 2.3 or 3.0 JSON SBOM as this project's inventory."
      className="max-w-xl"
    >
      {result ? (
        <SbomImportResultSummary
          result={result}
          onDone={onClose}
          onViewDependencies={
            onViewDependencies
              ? () => {
                  onClose()
                  onViewDependencies()
                }
              : undefined
          }
        />
      ) : (
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault()
            if (!canSubmit) return
            setErrorMsg(null)
            importMutation.mutate()
          }}
        >
          <div className="space-y-1.5">
            <label htmlFor="sbom-file" className="text-sm font-medium">
              SBOM File *
            </label>
            <Input
              id="sbom-file"
              type="file"
              accept=".json,application/json"
              onChange={(e) => setFile(e.target.files?.[0] ?? null)}
              disabled={importMutation.isPending}
            />
            <p className="text-xs text-muted-foreground">
              CycloneDX 1.4–1.6 or SPDX 2.2, 2.3 or 3.0 JSON (max 25 MiB). The file is parsed in memory and never stored.
            </p>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label htmlFor="sbom-branch" className="text-sm font-medium">
                Branch
              </label>
              <Select
                id="sbom-branch"
                value={branchChoice}
                onChange={(e) => setBranchChoice(e.target.value)}
                disabled={importMutation.isPending}
              >
                {protectedBranches.map((b) => (
                  <option key={b} value={b}>
                    {b}
                    {b === project.defaultBranch ? ' (default)' : ''}
                  </option>
                ))}
                <option value={CUSTOM_BRANCH_VALUE}>Other branch…</option>
              </Select>
              {branchChoice === CUSTOM_BRANCH_VALUE && (
                <Input
                  aria-label="Custom branch name"
                  value={customBranch}
                  onChange={(e) => setCustomBranch(e.target.value)}
                  placeholder="release/1.0"
                  maxLength={200}
                  disabled={importMutation.isPending}
                />
              )}
              <p className="text-[11px] text-muted-foreground">
                Only a protected branch updates the inventory.
              </p>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="sbom-commit" className="text-sm font-medium">
                Commit SHA (optional)
              </label>
              <Input
                id="sbom-commit"
                value={commitSha}
                onChange={(e) => setCommitSha(e.target.value)}
                placeholder="Defaults to sbom-<sha256>"
                maxLength={64}
                disabled={importMutation.isPending}
              />
            </div>
          </div>

          {isCliBaseline && (
            <div className="space-y-2 rounded-md border border-amber-300 bg-amber-50 p-3 text-xs text-amber-950">
              <div className="flex items-start gap-2">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-700" />
                <p>{CLI_REPLACE_WARNING}</p>
              </div>
              <label className="flex cursor-pointer items-center gap-2 font-medium">
                <input
                  type="checkbox"
                  checked={confirmedCliReplace}
                  onChange={(e) => setConfirmedCliReplace(e.target.checked)}
                  disabled={importMutation.isPending}
                />
                I understand and want to replace the CLI baseline inventory
              </label>
            </div>
          )}

          {errorMsg && (
            <div className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
              {errorMsg}
            </div>
          )}

          <div className="flex justify-end gap-2 pt-2">
            <Button
              type="button"
              variant="outline"
              onClick={onClose}
              disabled={importMutation.isPending}
            >
              Cancel
            </Button>
            <Button type="submit" disabled={!canSubmit}>
              <FileUp className="mr-1.5 h-4 w-4" />
              {importMutation.isPending ? 'Importing…' : 'Import SBOM'}
            </Button>
          </div>
        </form>
      )}
    </Dialog>
  )
}
