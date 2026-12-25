import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Check, Copy, RefreshCw, ShieldCheck, ShieldOff } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { apiBaseUrl, apiClient, extractErrorMessage } from '@/lib/api-client'
import { formatDateTime } from '@/lib/format'

const BADGES = [
  { kind: 'health', alt: 'Security health' },
  { kind: 'findings', alt: 'Critical and high findings' },
  { kind: 'licenses', alt: 'License compliance' },
] as const

// Docker serves the API on the portal's own origin, so a blank base URL means "this site".
function badgeUrl(slug: string, token: string, kind: string): string {
  const origin = apiBaseUrl.replace(/\/+$/, '') || window.location.origin
  return `${origin}/api/v1/badges/${encodeURIComponent(slug)}.svg?token=${encodeURIComponent(token)}&badge=${kind}`
}

export function ProjectBadgesCard({ projectId }: { projectId: string }) {
  const queryClient = useQueryClient()
  const [copied, setCopied] = useState<string | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const queryKey = ['projects', projectId, 'badges']

  const settings = useQuery({
    queryKey,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/projects/{id}/badges', {
        params: { path: { id: projectId } },
      })
      if (error || !data) throw new Error(extractErrorMessage(error, 'Failed to load badge settings'))
      return data
    },
  })

  const refresh = () => queryClient.invalidateQueries({ queryKey })
  const fail = (fallback: string) => (err: unknown) => setErrorMsg(err instanceof Error ? err.message : fallback)

  const enable = useMutation({
    mutationFn: async () => {
      const { error } = await apiClient.PUT('/api/v1/projects/{id}/badges', { params: { path: { id: projectId } } })
      if (error) throw new Error(extractErrorMessage(error, 'Failed to enable badges'))
    },
    onSuccess: () => { setErrorMsg(null); void refresh() },
    onError: fail('Failed to enable badges'),
  })

  const rotate = useMutation({
    mutationFn: async () => {
      const { error } = await apiClient.POST('/api/v1/projects/{id}/badges/rotate', { params: { path: { id: projectId } } })
      if (error) throw new Error(extractErrorMessage(error, 'Failed to rotate the badge token'))
    },
    onSuccess: () => { setErrorMsg(null); void refresh() },
    onError: fail('Failed to rotate the badge token'),
  })

  const disable = useMutation({
    mutationFn: async () => {
      const { error } = await apiClient.DELETE('/api/v1/projects/{id}/badges', { params: { path: { id: projectId } } })
      if (error) throw new Error(extractErrorMessage(error, 'Failed to disable badges'))
    },
    onSuccess: () => { setErrorMsg(null); void refresh() },
    onError: fail('Failed to disable badges'),
  })

  const copy = async (key: string, text: string) => {
    await navigator.clipboard.writeText(text)
    setCopied(key)
    setTimeout(() => setCopied(null), 2000)
  }

  const data = settings.data
  const markdown =
    data?.enabled && data.token
      ? BADGES.map((b) => `![${b.alt}](${badgeUrl(data.slug, data.token!, b.kind)})`).join('\n')
      : ''
  const busy = enable.isPending || rotate.isPending || disable.isPending

  return (
    <Card data-tour="project.badges">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <ShieldCheck className="h-4 w-4 text-primary" />
          README Badges
        </CardTitle>
        <CardDescription>
          Live health, critical/high and license badges for GitHub or Azure DevOps READMEs. A README cannot sign in, so
          the badge URL carries a secret token. Anyone holding the URL can see this project's grade and counts.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {errorMsg && (
          <div className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
            {errorMsg}
          </div>
        )}

        {settings.isPending && <p className="text-xs text-muted-foreground">Loading badge settings…</p>}
        {settings.isError && (
          <p className="text-xs text-destructive">
            {settings.error instanceof Error ? settings.error.message : 'Failed to load badge settings'}
          </p>
        )}

        {data && !data.enabled && (
          <div className="flex flex-wrap items-center gap-3">
            <Button disabled={busy} onClick={() => enable.mutate()}>
              <ShieldCheck className="h-4 w-4" />
              Enable badges
            </Button>
            <span className="text-xs text-muted-foreground">Off by default. Nothing is exposed until you enable it.</span>
          </div>
        )}

        {data?.enabled && data.token && (
          <>
            <div className="flex flex-wrap items-center gap-3">
              {BADGES.map((b) => (
                <img key={b.kind} src={badgeUrl(data.slug, data.token!, b.kind)} alt={b.alt} className="h-5" />
              ))}
            </div>

            <div className="relative">
              <pre
                aria-label="Badge Markdown"
                className="overflow-x-auto rounded-md border bg-muted/40 p-4 pr-24 font-mono text-xs leading-relaxed"
              >
                {markdown}
              </pre>
              <Button size="sm" variant="secondary" className="absolute right-2.5 top-2.5" onClick={() => void copy('md', markdown)}>
                {copied === 'md' ? (
                  <>
                    <Check className="h-3.5 w-3.5" /> Copied
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" /> Copy
                  </>
                )}
              </Button>
            </div>
            <p className="text-xs text-muted-foreground">
              The link uses the address you are browsing from. If GitHub or Azure DevOps cannot reach it, replace the host
              with the portal's public address. Enabled {formatDateTime(data.enabledAt)}
              {data.rotatedAt ? `, token rotated ${formatDateTime(data.rotatedAt)}` : ''}.
            </p>

            <div className="flex flex-wrap gap-2">
              <Button
                variant="outline"
                disabled={busy}
                onClick={() => {
                  if (window.confirm('Rotate the badge token? Every badge already embedded in a README stops working until its URL is replaced.')) {
                    rotate.mutate()
                  }
                }}
              >
                <RefreshCw className="h-4 w-4" />
                Rotate token
              </Button>
              <Button
                variant="outline"
                disabled={busy}
                onClick={() => {
                  if (window.confirm('Disable badges for this project? Every embedded badge stops working.')) {
                    disable.mutate()
                  }
                }}
              >
                <ShieldOff className="h-4 w-4" />
                Disable badges
              </Button>
            </div>
          </>
        )}
      </CardContent>
    </Card>
  )
}
