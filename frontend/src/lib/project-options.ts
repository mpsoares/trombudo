import type { components } from '../api/schema'

type ProjectPage = components['schemas']['PagedResponseOfProjectListItem']

export async function loadProjects<T extends Pick<ProjectPage['items'][number], 'id'>>(
  fetchPage: (page: number) => Promise<Pick<ProjectPage, 'totalCount'> & { items: T[] }>,
): Promise<T[]> {
  const projects: T[] = []
  const seen = new Set<string>()
  for (let page = 1; ; page++) {
    const { items, totalCount } = await fetchPage(page)
    for (const project of items) {
      if (seen.has(project.id)) throw new Error('Project list changed while loading. Please retry.')
      seen.add(project.id)
      projects.push(project)
    }
    if (projects.length === Number(totalCount)) return projects
    if (!items.length || projects.length > Number(totalCount)) {
      throw new Error('Project list changed while loading. Please retry.')
    }
  }
}

export function projectLabel(project: Pick<ProjectPage['items'][number], 'name' | 'slug'>): string {
  return `${project.name} (${project.slug})`
}
