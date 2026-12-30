import { useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { FolderGit2 } from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { toNumber } from '@/lib/format'
import { Notice, PublicConsent, RepositoryField } from './github-fields'
import { asksForConsent, findRepository, repositoryId } from './github-settings'
import { useGitHubConnection, useGitHubSettings } from './use-integration-provider'

type Summary = components['schemas']['GitHubProjectSummary']
type Project = components['schemas']['GitHubProjectResponse']
type Connection = components['schemas']['GitHubConnectionTest']
const endpoint = '/api/v1/integrations/github/projects/{id}'

export function GitHubProjectsCard() {
  const settings = useGitHubSettings()
  const connection = useGitHubConnection(settings.data?.connected === true)
  const [search, setSearch] = useState('')
  const [editing, setEditing] = useState<Summary | null>(null)
  const term = search.trim().toLowerCase()
  const projects = settings.data?.projects.filter((p) => !term || `${p.name} ${p.repository ?? ''}`.toLowerCase().includes(term)) ?? []

  return (
    <Card data-tour="admin.github-projects">
      <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="space-y-1">
          <CardTitle className="flex items-center gap-2 text-base">
            <FolderGit2 className="h-4 w-4 text-primary" />
            GitHub repositories of projects
          </CardTitle>
          <CardDescription>
            Bind each project to the repository that holds its code. The portal never guesses it from a scan or a pull request.
          </CardDescription>
        </div>
        <Input aria-label="Search projects" placeholder="Search projects" value={search} onChange={(e) => setSearch(e.target.value)} className="sm:w-64" />
      </CardHeader>
      <CardContent>
        {settings.isPending && <p role="status" className="text-sm text-muted-foreground">Loading projects…</p>}
        {settings.isError && <Notice kind="err">{settings.error.message}</Notice>}
        {settings.data && (projects.length === 0
          ? <p className="text-sm text-muted-foreground">{term ? 'No project matches the search.' : 'There are no projects yet.'}</p>
          : (
            <div className="max-h-[28rem] overflow-y-auto">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Project</TableHead>
                    <TableHead>Source repository</TableHead>
                    <TableHead>New issues</TableHead>
                    <TableHead>Automation</TableHead>
                    <TableHead className="text-right">Action</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {projects.map((project) => (
                    <TableRow key={project.projectId}>
                      <TableCell className="font-medium [overflow-wrap:anywhere]">{project.name}</TableCell>
                      <TableCell className="[overflow-wrap:anywhere]">{project.repository ?? <span className="text-muted-foreground">Not bound</span>}</TableCell>
                      <TableCell className="text-xs [overflow-wrap:anywhere]">
                        {project.issues.blockedReason
                          ? <span className="text-muted-foreground">{project.issues.blockedReason}</span>
                          : <>{project.issues.repository}{project.issueTarget === 'Central' && ' (central)'}</>}
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap gap-1">
                          {project.postPrComments && <Badge variant="secondary">PR comments</Badge>}
                          {project.autoCreateEnabled && <Badge variant="secondary">Automatic issues</Badge>}
                          {!project.postPrComments && !project.autoCreateEnabled && <span className="text-xs text-muted-foreground">Off</span>}
                        </div>
                      </TableCell>
                      <TableCell className="text-right">
                        <Button type="button" size="sm" variant="outline" aria-label={`Edit GitHub settings of ${project.name}`} onClick={() => setEditing(project)}>Edit</Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          ))}
      </CardContent>
      {editing && (
        <ProjectDialog project={editing} central={settings.data?.central.repository ?? null} connected={settings.data?.connected === true}
          connection={connection.data} onClose={() => setEditing(null)} />
      )}
    </Card>
  )
}

function ProjectDialog({ project, central, connected, connection, onClose }: {
  project: Summary
  central: string | null
  connected: boolean
  connection?: Connection
  onClose: () => void
}) {
  const queryClient = useQueryClient()
  const query = useQuery({
    queryKey: ['integrations', 'github', 'project', project.projectId],
    gcTime: 0,
    refetchOnWindowFocus: false,
    queryFn: async () => {
      const { data, error } = await apiClient.GET(endpoint, { params: { path: { id: project.projectId } } })
      if (error || !data) throw new Error(extractErrorMessage(error, 'Failed to load the project settings'))
      return data
    },
  })
  const save = useMutation({
    mutationFn: async (body: components['schemas']['UpdateGitHubProjectRequest']) => {
      const { data, error } = await apiClient.PUT(endpoint, { params: { path: { id: project.projectId } }, body })
      if (error || !data) throw new Error(extractErrorMessage(error, 'Failed to save the project settings'))
      return data
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['integrations', 'github'] })
      void queryClient.invalidateQueries({ queryKey: ['work-items'] })
      void queryClient.invalidateQueries({ queryKey: ['project-ai-settings', project.projectId] })
      onClose()
    },
  })
  return (
    <Dialog open title={`GitHub settings of ${project.name}`} onClose={() => { if (!save.isPending) onClose() }} className="max-h-[90dvh] overflow-y-auto">
      <div className="space-y-4 text-sm">
        {!connected && <Notice kind="warn">GitHub is not connected yet. Save the connection first, then choose a repository.</Notice>}
        {query.isPending && <p role="status">Loading…</p>}
        {query.isError && <Notice kind="err">{query.error.message}</Notice>}
        {query.data && (
          <ProjectForm saved={query.data} central={central} connection={connection} pending={save.isPending}
            error={save.isError ? save.error.message : null} onSave={(body) => save.mutate(body)} onCancel={onClose} />
        )}
      </div>
    </Dialog>
  )
}

function ProjectForm({ saved, central, connection, pending, error, onSave, onCancel }: {
  saved: Project
  central: string | null
  connection?: Connection
  pending: boolean
  error: string | null
  onSave: (body: components['schemas']['UpdateGitHubProjectRequest']) => void
  onCancel: () => void
}) {
  const savedRepository = saved.source.repositoryId == null ? '' : String(saved.source.repositoryId)
  const [source, setSource] = useState(savedRepository)
  const [target, setTarget] = useState(saved.issueTarget)
  const [comments, setComments] = useState(saved.postPrComments)
  const [automatic, setAutomatic] = useState(saved.autoCreateEnabled)
  const [severity, setSeverity] = useState(saved.autoCreateMinSeverity)
  const [kev, setKev] = useState(saved.autoCreateOnKev)
  const [epss, setEpss] = useState(String(toNumber(saved.autoCreateEpssThreshold)))
  const [publicIssues, setPublicIssues] = useState(saved.publicIssuesAllowed)
  const [publicComments, setPublicComments] = useState(saved.publicPrCommentsAllowed)

  const repository = findRepository(connection?.repositories, source)
  const unchanged = source === savedRepository
  const name = repository?.name ?? (unchanged ? saved.source.repository : null) ?? `repository ${source}`
  const isPublic = repository?.visibility === 'public'
  const askIssues = target === 'Source' && asksForConsent(source, repository)
  const askComments = asksForConsent(source, repository)
  const sourceId = repositoryId(source)
  const destination = target === 'Source' ? (source ? name : null) : target === 'Central' ? central : null

  function submit(e: FormEvent) {
    e.preventDefault()
    if (sourceId === undefined) return
    onSave({
      revision: saved.revision,
      repositoryId: sourceId,
      issueTarget: target,
      postPrComments: comments && sourceId !== null,
      autoCreateEnabled: automatic && target !== 'Disabled',
      autoCreateMinSeverity: severity,
      autoCreateOnKev: kev,
      autoCreateEpssThreshold: epss,
      // Consent belongs to the repository, so it stays when only the target of the issues changes.
      allowPublicIssues: target === 'Source' ? askIssues && publicIssues : saved.publicIssuesAllowed && unchanged,
      allowPublicPrComments: askComments && publicComments,
    })
  }

  return (
    <form onSubmit={submit}>
      <fieldset disabled={pending} className="min-w-0 space-y-4">
        <RepositoryField id="github-source" label="Source repository" empty="Not bound" value={source} saved={saved.source} connection={connection}
          onChange={(value) => { setSource(value); setPublicIssues(false); setPublicComments(false) }} />
        {sourceId === undefined && <Notice kind="err">Enter a numeric repository ID.</Notice>}
        <div className="space-y-1.5">
          <label htmlFor="github-target" className="font-medium">New issues go to</label>
          <Select id="github-target" value={target} onChange={(e) => setTarget(e.target.value)}>
            <option value="Source">Source repository</option>
            <option value="Central">Central repository{central ? ` (${central})` : ' (not set)'}</option>
            <option value="Disabled">Nowhere, no issues for this project</option>
          </Select>
          <p className="text-xs text-muted-foreground [overflow-wrap:anywhere]">
            {destination ? `New issues are created in ${destination}.` : 'No issues can be created with this choice.'}
          </p>
        </div>
        {askIssues && <PublicConsent kind="issues" isPublic={isPublic} repository={name} checked={publicIssues} onChange={setPublicIssues} />}
        <div className="space-y-3 rounded-md border bg-muted/30 p-3">
          <label className="flex cursor-pointer items-center gap-2 font-medium">
            <input type="checkbox" checked={automatic && target !== 'Disabled'} disabled={target === 'Disabled'} onChange={(e) => setAutomatic(e.target.checked)} />
            Create issues automatically for new serious findings
          </label>
          <div className="grid gap-3 sm:grid-cols-3">
            <label className="space-y-1 text-xs">
              <span>Minimum severity</span>
              <Select value={severity} onChange={(e) => setSeverity(e.target.value as Project['autoCreateMinSeverity'])} className="h-8 text-xs">
                {['Critical', 'High', 'Medium', 'Low'].map((value) => <option key={value}>{value}</option>)}
              </Select>
            </label>
            <label className="space-y-1 text-xs">
              <span>Or EPSS from</span>
              <Input type="number" min="0" max="1" step="0.05" required value={epss} onChange={(e) => setEpss(e.target.value)} className="h-8 text-xs" />
            </label>
            <label className="flex cursor-pointer items-center gap-1.5 text-xs">
              <input type="checkbox" checked={kev} onChange={(e) => setKev(e.target.checked)} />
              Or known exploited (KEV)
            </label>
          </div>
        </div>
        <label className="flex cursor-pointer items-center gap-2 font-medium">
          <input type="checkbox" checked={comments && source !== ''} disabled={source === ''} onChange={(e) => setComments(e.target.checked)} />
          Post AI review comments on pull requests of the source repository
        </label>
        {askComments && <PublicConsent kind="comments" isPublic={isPublic} repository={name} checked={publicComments} onChange={setPublicComments} />}
        {(askIssues || askComments) && <p className="text-xs text-muted-foreground">These permissions apply to every project that uses this repository.</p>}
        {error && <Notice kind="err">{error}</Notice>}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" onClick={onCancel}>Cancel</Button>
          <Button type="submit">{pending ? 'Saving…' : 'Save'}</Button>
        </div>
      </fieldset>
    </form>
  )
}
