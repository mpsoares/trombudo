import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, useContext } from 'react'
import { Owner } from '@/Access'
import { api, read, type Backup } from '@/api/client'
import { Button } from '@/components/button'
import { Dialog } from '@/components/dialog'

function size(bytes: number) {
  const megabytes = bytes / 1024 / 1024
  return megabytes < 1024 ? `${megabytes.toFixed(1)} MB` : `${(megabytes / 1024).toFixed(1)} GB`
}

/** @param version Changes when there can be other backups. */
export function Backups({ name, version }: { name: string; version?: string }) {
  const client = useQueryClient()
  const owner = useContext(Owner)
  const [deleting, setDeleting] = useState<Backup>()
  const { data, error } = useQuery({
    queryKey: ['backups', name, version],
    queryFn: () => read(api.GET('/api/companies/{name}/backups', { params: { path: { name } } })),
    retry: false,
  })
  const remove = useMutation({
    mutationFn: (id: string) => read(api.DELETE('/api/companies/{name}/backups/{id}', { params: { path: { name, id } } })),
    onSuccess: () => setDeleting(undefined),
    onSettled: () => client.invalidateQueries(),
  })

  if (error) return <p role="alert">{error.message}</p>
  if (!data) return <p className="text-muted-foreground">Loading backups…</p>
  if (data.length === 0) return <p className="text-muted-foreground">No backups in this tool.</p>
  return (
    <>
      <ul className="space-y-3">
        {data.map((backup) => {
          const when = new Date(backup.createdAt).toLocaleString()
          return (
            <li key={backup.id} className="space-y-1">
              <p>
                {when}, {size(Number(backup.size))}
                {backup.version && <span className="text-muted-foreground"> (version {backup.version})</span>}
              </p>
              <p className="text-xs break-all text-muted-foreground">SHA-256 {backup.sha256}</p>
              {owner && <div className="flex gap-3">
                <a
                  className="underline underline-offset-2"
                  href={`/api/companies/${name}/backups/${backup.id}`}
                  aria-label={`Download the backup of ${name} from ${when}`}
                >
                  Download
                </a>
                <button
                  type="button"
                  className="cursor-pointer underline underline-offset-2"
                  aria-label={`Delete the backup of ${name} from ${when}`}
                  onClick={() => setDeleting(backup)}
                >
                  Delete
                </button>
              </div>}
            </li>
          )
        })}
      </ul>
      {deleting && (
        <Dialog title={`Delete this backup of ${name}?`} onClose={() => setDeleting(undefined)}>
          <p className="text-sm">The backup from {new Date(deleting.createdAt).toLocaleString()} cannot be brought back.</p>
          {remove.error && (
            <p role="alert" className="rounded-md border border-destructive p-3 text-sm">
              {remove.error.message}
            </p>
          )}
          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={() => setDeleting(undefined)} disabled={remove.isPending}>
              Cancel
            </Button>
            <Button variant="destructive" onClick={() => remove.mutate(deleting.id)} disabled={remove.isPending}>
              Delete
            </Button>
          </div>
        </Dialog>
      )}
    </>
  )
}
