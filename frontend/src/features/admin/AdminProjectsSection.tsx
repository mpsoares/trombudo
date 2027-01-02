import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Archive, ArrowRight, FolderGit2, FolderKanban, GitBranch, Plus, Shield } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Select } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ProjectBadgesCard } from '@/features/projects/ProjectBadgesCard'
import { ProjectFormModal } from '@/features/projects/ProjectFormModal'
import { ProjectGroupsModal } from '@/features/projects/ProjectGroupsModal'
import { VendorBadge } from '@/features/projects/VendorBadge'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { tierBadgeClass, tierLabel } from '@/lib/format'
import { Link, useRouter } from '@/lib/router'

export function AdminProjectsSection() {
  const auth = useAuth()
  const { navigate } = useRouter()

  const [createModalOpen, setCreateModalOpen] = useState(false)
  const [groupsModalOpen, setGroupsModalOpen] = useState(false)
  const [selectedBadgeProjectId, setSelectedBadgeProjectId] = useState('')

  const projectsQuery = useQuery({
    queryKey: ['admin', 'projects', 'overview'],
    enabled: auth.isAdmin,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/projects', {
        params: { query: { page: 1, pageSize: 50, includeArchived: true } },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load projects'))
      }
      return data
    },
  })

  const projects = projectsQuery.data?.items ?? []

  return (
    <div className="space-y-6">
      <Card data-tour="admin.projects">
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div className="space-y-1">
            <CardTitle className="flex items-center gap-2 text-base">
              <FolderGit2 className="h-4 w-4 text-primary" />
              Repositories, Product Groups &amp; Branches
            </CardTitle>
            <CardDescription>
              Create projects, manage product groups, and jump straight into any project workspace to
              edit metadata, protected branches, CI onboarding, or lifecycle controls.
            </CardDescription>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button type="button" variant="outline" size="sm" onClick={() => setGroupsModalOpen(true)}>
              <FolderKanban className="mr-1.5 h-4 w-4" />
              Product Groups
            </Button>
            <Button type="button" size="sm" onClick={() => setCreateModalOpen(true)}>
              <Plus className="mr-1.5 h-4 w-4" />
              New Project
            </Button>
            <Link
              to="/projects"
              className="inline-flex h-9 items-center gap-1.5 rounded-md border bg-background px-3 text-xs font-medium hover:bg-accent hover:text-accent-foreground"
            >
              Full Directory
              <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          </div>
        </CardHeader>

        <CardContent>
          {projectsQuery.isError && (
            <div className="mb-3 rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
              {projectsQuery.error instanceof Error ? projectsQuery.error.message : 'Failed to load projects'}
            </div>
          )}

          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Project</TableHead>
                <TableHead>Group / Owner</TableHead>
                <TableHead>Default &amp; Protected Branches</TableHead>
                <TableHead>Status</TableHead>
                <TableHead className="text-right">Manage</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {projectsQuery.isPending && (
                <TableRow>
                  <TableCell colSpan={5} className="text-muted-foreground">
                    Loading projects…
                  </TableCell>
                </TableRow>
              )}
              {!projectsQuery.isPending && projects.length === 0 && (
                <TableRow>
                  <TableCell colSpan={5} className="text-muted-foreground">
                    No projects yet. Create a project or upload a scan from the Tromba CLI.
                  </TableCell>
                </TableRow>
              )}
              {projects.map((p) => {
                const protectedBranches = p.protectedBranches ?? []
                return (
                  <TableRow key={p.id} className={p.isArchived ? 'opacity-65' : undefined}>
                    <TableCell>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Link
                          to={`/projects/${p.id}`}
                          className="text-xs font-semibold text-foreground hover:underline"
                        >
                          {p.name}
                        </Link>
                        <Badge variant="outline" className={tierBadgeClass(p.criticalityTier)}>
                          {tierLabel(p.criticalityTier)}
                        </Badge>
                        <VendorBadge project={p} />
                      </div>
                      <p className="font-mono text-[11px] text-muted-foreground">{p.slug}</p>
                    </TableCell>
                    <TableCell className="text-xs">
                      <p className="font-medium">{p.groupName ?? 'Ungrouped'}</p>
                      {p.ownerTeam && <p className="text-muted-foreground">{p.ownerTeam}</p>}
                    </TableCell>
                    <TableCell className="text-xs">
                      <div className="flex flex-wrap items-center gap-1">
                        <Badge variant="secondary" className="gap-1 font-mono text-[11px]">
                          <GitBranch className="h-3 w-3" />
                          {p.defaultBranch}
                        </Badge>
                        {protectedBranches
                          .filter((b) => b !== p.defaultBranch)
                          .map((branch) => (
                            <Badge key={branch} variant="outline" className="gap-1 font-mono text-[11px]">
                              <Shield className="h-2.5 w-2.5" />
                              {branch}
                            </Badge>
                          ))}
                      </div>
                    </TableCell>
                    <TableCell>
                      {p.isArchived ? (
                        <Badge variant="secondary" className="gap-1">
                          <Archive className="h-3 w-3" />
                          Archived
                        </Badge>
                      ) : (
                        <Badge
                          variant="outline"
                          className="border-emerald-200 bg-emerald-50 text-emerald-700"
                        >
                          Active
                        </Badge>
                      )}
                    </TableCell>
                    <TableCell className="text-right">
                      <Link
                        to={`/projects/${p.id}`}
                        className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
                      >
                        Settings
                        <ArrowRight className="h-3.5 w-3.5" />
                      </Link>
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      {/* README Badges — reuses existing ProjectBadgesCard */}
      <Card data-tour="admin.badges">
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle className="text-base">Project README Badges</CardTitle>
            <CardDescription>
              Select a project to inspect, rotate, or disable its SVG README badge tokens.
            </CardDescription>
          </div>
          <Select
            aria-label="Select project for README badges"
            value={selectedBadgeProjectId}
            onChange={(e) => setSelectedBadgeProjectId(e.target.value)}
            className="sm:w-72"
          >
            <option value="">Select a project…</option>
            {projects.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name} ({p.slug})
              </option>
            ))}
          </Select>
        </CardHeader>
        {selectedBadgeProjectId && (
          <CardContent>
            <ProjectBadgesCard projectId={selectedBadgeProjectId} />
          </CardContent>
        )}
      </Card>

      <ProjectFormModal
        open={createModalOpen}
        editing={null}
        onClose={() => setCreateModalOpen(false)}
        onSaved={(created) => {
          navigate(`/projects/${created.id}`)
        }}
      />

      <ProjectGroupsModal open={groupsModalOpen} onClose={() => setGroupsModalOpen(false)} />
    </div>
  )
}
