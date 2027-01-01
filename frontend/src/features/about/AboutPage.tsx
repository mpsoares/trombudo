import { useMemo, useState, type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  ExternalLink,
  FileText,
  Info,
  Layers,
  Scale,
  Search,
  Server,
} from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import {
  DEFAULT_OPEN_SECTIONS,
  filterNoticesText,
  formatVersionSummary,
  resolveFrontendVersion,
} from './about-utils'

interface CollapsibleSectionProps {
  title: string
  subtitle?: string
  icon: typeof Info
  badge?: ReactNode
  open: boolean
  onToggle: () => void
  children: ReactNode
}

function CollapsibleSection({
  title,
  subtitle,
  icon: Icon,
  badge,
  open,
  onToggle,
  children,
}: CollapsibleSectionProps) {
  return (
    <Card className="overflow-hidden">
      <button
        type="button"
        onClick={onToggle}
        aria-expanded={open}
        className="flex w-full items-center justify-between gap-3 px-5 py-4 text-left transition-colors hover:bg-muted/40"
      >
        <div className="flex min-w-0 items-center gap-3">
          {open ? (
            <ChevronDown className="h-4 w-4 shrink-0 text-muted-foreground" />
          ) : (
            <ChevronRight className="h-4 w-4 shrink-0 text-muted-foreground" />
          )}
          <Icon className="h-4 w-4 shrink-0 text-muted-foreground" />
          <div className="min-w-0">
            <div className="text-sm font-semibold">{title}</div>
            {subtitle && <div className="truncate text-xs text-muted-foreground">{subtitle}</div>}
          </div>
        </div>
        {badge && <div className="shrink-0">{badge}</div>}
      </button>
      {open && <div className="border-t px-5 py-4">{children}</div>}
    </Card>
  )
}

export function AboutPage() {
  const [openSections, setOpenSections] = useState<Record<keyof typeof DEFAULT_OPEN_SECTIONS, boolean>>({
    ...DEFAULT_OPEN_SECTIONS,
  })
  const [noticesFilter, setNoticesFilter] = useState('')
  const [copiedTarget, setCopiedTarget] = useState<'versions' | 'notices' | null>(null)
  const [copyError, setCopyError] = useState<string | null>(null)

  const frontendVersion = resolveFrontendVersion(import.meta.env.VITE_APP_VERSION)

  const aboutQuery = useQuery({
    queryKey: ['system', 'about'],
    queryFn: async () => {
      const { data, error, response } = await apiClient.GET('/api/v1/about')
      if (error || !data) {
        throw new Error(extractErrorMessage(error, `Request failed (HTTP ${response?.status ?? 'unknown'})`))
      }
      return data
    },
    staleTime: 60_000,
  })

  const toggle = (key: keyof typeof DEFAULT_OPEN_SECTIONS) => {
    setOpenSections((prev) => ({ ...prev, [key]: !prev[key] }))
  }

  const filteredNotices = useMemo(
    () => filterNoticesText(aboutQuery.data?.thirdPartyNotices.text ?? '', noticesFilter),
    [aboutQuery.data?.thirdPartyNotices.text, noticesFilter],
  )

  const handleCopy = async (target: 'versions' | 'notices', text: string) => {
    setCopyError(null)
    try {
      await navigator.clipboard.writeText(text)
      setCopiedTarget(target)
      window.setTimeout(() => setCopiedTarget((cur) => (cur === target ? null : cur)), 2000)
    } catch {
      setCopyError('Clipboard access is unavailable in this browser context.')
    }
  }

  const handleDownloadNotices = () => {
    const text = aboutQuery.data?.thirdPartyNotices.text
    if (!text) return
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'THIRD-PARTY-NOTICES.txt'
    document.body.appendChild(a)
    a.click()
    a.remove()
    URL.revokeObjectURL(url)
  }

  if (aboutQuery.isPending) {
    return (
      <div className="mx-auto max-w-4xl space-y-3">
        {[1, 2, 3, 4, 5].map((i) => (
          <div key={i} className="h-14 animate-pulse rounded-lg border bg-muted/40" />
        ))}
      </div>
    )
  }

  if (aboutQuery.isError) {
    return (
      <div className="mx-auto max-w-4xl space-y-3">
        <div
          role="alert"
          className="flex items-center justify-between gap-3 rounded-lg border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm text-destructive"
        >
          <span>Could not load system information: {aboutQuery.error.message}</span>
          <Button variant="outline" size="sm" onClick={() => void aboutQuery.refetch()}>
            Retry
          </Button>
        </div>
      </div>
    )
  }

  const about = aboutQuery.data
  const enabledCount = about.modules.filter((m) => m.enabled).length

  return (
    <div className="mx-auto max-w-4xl space-y-3">
      {copyError && (
        <div role="alert" className="rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-900">
          {copyError}
        </div>
      )}

      {/* 1. About */}
      <CollapsibleSection
        title="About"
        subtitle="Product information and installation overview"
        icon={Info}
        open={openSections.about}
        onToggle={() => toggle('about')}
      >
        <div className="flex items-start gap-4">
          <img src="/brand/tromba-icon.svg" alt="Tromba" className="mt-0.5 h-10 w-10 shrink-0 rounded-md" />
          <div className="min-w-0 space-y-2 text-sm">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-base font-semibold">{about.product.name}</span>
              <Badge variant="secondary" className="font-mono text-xs">
                v{about.versions.portalApi}
              </Badge>
            </div>
            <p className="text-muted-foreground">{about.product.description}</p>
            <div className="flex flex-wrap items-center gap-x-5 gap-y-1 pt-1 text-xs text-muted-foreground">
              {about.product.companyName && (
                <span>
                  Organization: <strong className="font-medium text-foreground">{about.product.companyName}</strong>
                </span>
              )}
              <span>Copyright © 2026 Pedro Soares</span>
              <a
                href={about.product.repositoryUrl}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1 text-primary hover:underline"
              >
                Repository
                <ExternalLink className="h-3 w-3" />
              </a>
            </div>
          </div>
        </div>
      </CollapsibleSection>

      {/* 2. Versions */}
      <CollapsibleSection
        title="Versions"
        subtitle="Portal API, frontend build, runtime, and database versions"
        icon={Server}
        badge={
          <Badge variant="outline" className="font-mono text-xs">
            {about.versions.portalApi}
          </Badge>
        }
        open={openSections.versions}
        onToggle={() => toggle('versions')}
      >
        <div className="space-y-3">
          <dl className="grid grid-cols-1 gap-x-6 gap-y-2.5 text-sm sm:grid-cols-2">
            <div>
              <dt className="text-xs text-muted-foreground">Portal API</dt>
              <dd className="font-mono text-xs font-medium">{about.versions.portalApi}</dd>
            </div>
            <div>
              <dt className="text-xs text-muted-foreground">Frontend Build</dt>
              <dd className="font-mono text-xs font-medium">{frontendVersion}</dd>
            </div>
            {about.versions.commitSha && (
              <div>
                <dt className="text-xs text-muted-foreground">Build Commit</dt>
                <dd className="font-mono text-xs font-medium">{about.versions.commitSha}</dd>
              </div>
            )}
            <div>
              <dt className="text-xs text-muted-foreground">.NET Runtime</dt>
              <dd className="font-mono text-xs font-medium">{about.versions.dotnetRuntime}</dd>
            </div>
            <div>
              <dt className="text-xs text-muted-foreground">PostgreSQL</dt>
              <dd className="font-mono text-xs font-medium">{about.versions.postgresVersion ?? 'Unavailable'}</dd>
            </div>
          </dl>
          <div className="pt-1">
            <Button
              variant="outline"
              size="sm"
              onClick={() => void handleCopy('versions', formatVersionSummary(about.versions, frontendVersion))}
            >
              {copiedTarget === 'versions' ? (
                <>
                  <Check className="mr-1.5 h-3.5 w-3.5" />
                  Copied
                </>
              ) : (
                <>
                  <Copy className="mr-1.5 h-3.5 w-3.5" />
                  Copy version summary
                </>
              )}
            </Button>
          </div>
        </div>
      </CollapsibleSection>

      {/* 3. Enabled Modules */}
      <CollapsibleSection
        title="Enabled Modules"
        subtitle="Active portal capabilities and background services"
        icon={Layers}
        badge={
          <Badge variant="secondary" className="text-xs">
            {enabledCount}/{about.modules.length} active
          </Badge>
        }
        open={openSections.modules}
        onToggle={() => toggle('modules')}
      >
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          {about.modules.map((mod) => (
            <div
              key={mod.key}
              className="flex items-center justify-between gap-2 rounded-md border bg-muted/20 px-3 py-2 text-xs"
            >
              <span className="font-medium">{mod.label}</span>
              <Badge
                variant={mod.enabled ? 'outline' : 'secondary'}
                className={
                  mod.enabled
                    ? 'border-emerald-200 bg-emerald-50 text-emerald-700'
                    : 'text-muted-foreground'
                }
              >
                {mod.detail ?? (mod.enabled ? 'Enabled' : 'Disabled')}
              </Badge>
            </div>
          ))}
        </div>
      </CollapsibleSection>

      {/* 4. License */}
      <CollapsibleSection
        title="License"
        subtitle="Tromba Portal software license"
        icon={Scale}
        badge={
          <Badge variant="outline" className="font-mono text-xs">
            {about.license.spdxId}
          </Badge>
        }
        open={openSections.license}
        onToggle={() => toggle('license')}
      >
        <div className="space-y-3">
          <p className="text-xs leading-relaxed text-muted-foreground">
            Tromba CLI is always MIT. Existing MIT releases of Trombudo remain MIT; future cloud and enterprise
            features may require a commercial license.{' '}
            <a
              href="https://tromba.dev/docs/editions-and-roadmap"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 text-primary hover:underline"
            >
              Editions &amp; Roadmap
              <ExternalLink className="h-3 w-3" />
            </a>
          </p>
          <pre className="max-h-96 overflow-auto rounded-md border bg-muted/30 p-3 font-mono text-xs leading-relaxed whitespace-pre-wrap">
            {about.license.text}
          </pre>
        </div>
      </CollapsibleSection>

      {/* 5. Third-Party Notices */}
      <CollapsibleSection
        title="Third-Party Notices"
        subtitle={`Open-source attributions generated by ${about.thirdPartyNotices.generatedBy}`}
        icon={FileText}
        badge={
          <Badge variant="secondary" className="text-xs">
            Generated by {about.thirdPartyNotices.generatedBy}
          </Badge>
        }
        open={openSections.notices}
        onToggle={() => toggle('notices')}
      >
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="relative min-w-[220px] flex-1">
              <Search className="pointer-events-none absolute top-2.5 left-2.5 h-3.5 w-3.5 text-muted-foreground" />
              <Input
                value={noticesFilter}
                onChange={(e) => setNoticesFilter(e.target.value)}
                placeholder="Filter notices by package or license…"
                aria-label="Filter third-party notices"
                className="h-8 pl-8 text-xs"
              />
            </div>
            <div className="flex items-center gap-2">
              <Button
                variant="outline"
                size="sm"
                onClick={() => void handleCopy('notices', about.thirdPartyNotices.text)}
              >
                {copiedTarget === 'notices' ? (
                  <>
                    <Check className="mr-1.5 h-3.5 w-3.5" />
                    Copied
                  </>
                ) : (
                  <>
                    <Copy className="mr-1.5 h-3.5 w-3.5" />
                    Copy
                  </>
                )}
              </Button>
              <Button variant="outline" size="sm" onClick={handleDownloadNotices}>
                <Download className="mr-1.5 h-3.5 w-3.5" />
                Download
              </Button>
            </div>
          </div>

          {filteredNotices.isFiltered && (
            <p className="text-xs text-muted-foreground">
              Showing {filteredNotices.matchedLines} matching line(s) out of {filteredNotices.totalLines}.
            </p>
          )}

          {filteredNotices.matchedLines === 0 ? (
            <p className="rounded-md border bg-muted/20 p-4 text-center text-xs text-muted-foreground">
              No notice lines match &ldquo;{noticesFilter}&rdquo;.
            </p>
          ) : (
            <pre className="max-h-[28rem] overflow-auto rounded-md border bg-muted/30 p-3 font-mono text-xs leading-relaxed whitespace-pre-wrap">
              {filteredNotices.text}
            </pre>
          )}
        </div>
      </CollapsibleSection>
    </div>
  )
}
