import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Plus, Trash2 } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { toNumber } from '@/lib/format'

export function ProjectGroupsModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const queryClient = useQueryClient()
  const [slug, setSlug] = useState('')
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const groupsQuery = useQuery({
    queryKey: ['project-groups'],
    enabled: open,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/project-groups')
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load groups'))
      }
      return data
    },
  })

  const createMutation = useMutation({
    mutationFn: async () => {
      const { data, error } = await apiClient.POST('/api/v1/project-groups', {
        body: {
          slug: slug.trim().toLowerCase(),
          name: name.trim(),
          description: description.trim() || null,
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to create group'))
      }
      return data
    },
    onSuccess: () => {
      setSlug('')
      setName('')
      setDescription('')
      setErrorMsg(null)
      void queryClient.invalidateQueries({ queryKey: ['project-groups'] })
    },
    onError: (err) => setErrorMsg(err instanceof Error ? err.message : 'Failed to create group'),
  })

  const deleteMutation = useMutation({
    mutationFn: async (id: string) => {
      const { error } = await apiClient.DELETE('/api/v1/project-groups/{id}', {
        params: { path: { id } },
      })
      if (error) {
        throw new Error(extractErrorMessage(error, 'Failed to delete group'))
      }
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['project-groups'] })
      void queryClient.invalidateQueries({ queryKey: ['projects'] })
    },
    onError: (err) => setErrorMsg(err instanceof Error ? err.message : 'Failed to delete group'),
  })

  return (
    <Dialog
      open={open}
      onClose={onClose}
      title="Product & System Groups"
      description="Group related repositories and microservices under one logical product."
      className="max-w-xl"
    >
      <div className="space-y-5">
        <form
          className="space-y-3 rounded-md border bg-muted/30 p-3"
          onSubmit={(e) => {
            e.preventDefault()
            if (!slug.trim() || !name.trim()) {
              setErrorMsg('Slug and Name are required.')
              return
            }
            setErrorMsg(null)
            createMutation.mutate()
          }}
        >
          <p className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
            New Product Group
          </p>
          <div className="grid gap-2 sm:grid-cols-2">
            <Input
              required
              value={slug}
              onChange={(e) => setSlug(e.target.value)}
              placeholder="Slug (e.g., payments-core)"
            />
            <Input
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Name (e.g., Payments Core)"
            />
          </div>
          <div className="flex gap-2">
            <Input
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Optional description"
            />
            <Button type="submit" disabled={createMutation.isPending}>
              <Plus className="h-4 w-4" />
              Add
            </Button>
          </div>
        </form>

        {errorMsg && (
          <div className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
            {errorMsg}
          </div>
        )}

        <div className="space-y-2">
          {(groupsQuery.data ?? []).length === 0 ? (
            <p className="py-6 text-center text-xs text-muted-foreground">
              No product groups created yet.
            </p>
          ) : (
            (groupsQuery.data ?? []).map((g) => (
              <div
                key={g.id}
                className="flex items-center justify-between gap-3 rounded-md border p-3 text-sm"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="font-semibold">{g.name}</span>
                    <span className="font-mono text-xs text-muted-foreground">{g.slug}</span>
                  </div>
                  {g.description && (
                    <p className="truncate text-xs text-muted-foreground">{g.description}</p>
                  )}
                </div>
                <div className="flex items-center gap-2">
                  <Badge variant="secondary">{toNumber(g.projectCount)} projects</Badge>
                  <Button
                    variant="ghost"
                    size="icon"
                    aria-label={`Delete group ${g.name}`}
                    disabled={deleteMutation.isPending}
                    onClick={() => {
                      if (
                        window.confirm(
                          `Delete group "${g.name}"? Assigned projects will become ungrouped.`,
                        )
                      ) {
                        deleteMutation.mutate(g.id)
                      }
                    }}
                  >
                    <Trash2 className="h-4 w-4 text-destructive" />
                  </Button>
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </Dialog>
  )
}
