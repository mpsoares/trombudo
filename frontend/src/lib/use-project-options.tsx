import { useQuery } from '@tanstack/react-query'
import { Button } from '@/components/ui/button'
import { apiClient, extractErrorMessage } from './api-client'
import { loadProjects, projectLabel } from './project-options'

export function useProjectOptions(enabled = true) {
  return useQuery({
    queryKey: ['projects', 'selector'],
    enabled,
    queryFn: ({ signal }) => loadProjects(async (page) => {
      const { data, error } = await apiClient.GET('/api/v1/projects', {
        params: { query: { page, pageSize: 200 } },
        signal,
      })
      if (error || !data) throw new Error(extractErrorMessage(error, 'Failed to load projects'))
      return data
    }),
  })
}

type ProjectQuery = ReturnType<typeof useProjectOptions>

export function projectUnavailable(query: ProjectQuery, selected: string) {
  return !!selected && !query.data?.some((project) => project.id === selected)
}

export function ProjectOptions({ query, selected }: { query: ProjectQuery; selected: string }) {
  return <>
    {projectUnavailable(query, selected) && <option value={selected} disabled>Unavailable — choose again</option>}
    {query.isLoading && <option disabled value="">Loading projects…</option>}
    {query.data?.map((project) => <option key={project.id} value={project.id}>{projectLabel(project)}</option>)}
  </>
}

export function ProjectLookupError({ query }: { query: ProjectQuery }) {
  if (!query.isError) return null
  return (
    <div role="alert" className="flex items-center gap-2 text-sm text-destructive">
      {query.error.message}
      <Button type="button" size="sm" variant="outline" disabled={query.isFetching} onClick={() => void query.refetch()}>
        Retry projects
      </Button>
    </div>
  )
}
