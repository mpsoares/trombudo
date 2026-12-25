import { useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Copy, KeyRound, Plus, UserCheck, UserX } from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { FormError } from '@/features/auth/AuthLayout'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { formatDateTime } from '@/lib/format'

type AdminUser = components['schemas']['AdminUserResponse']
type Role = AdminUser['role']

const ROLES: Role[] = ['Dev', 'Auditor', 'Admin']
const USERS_KEY = ['admin', 'users'] as const

/** A temporary password the server generated. It is shown once and cannot be fetched again. */
interface RevealedPassword {
  email: string
  password: string
  reason: 'created' | 'reset'
}

/**
 * Local account management (`/api/v1/admin/users`). Self-contained so the `/admin` console (ADM-01) can mount it as a tab.
 */
export function UsersPage() {
  const auth = useAuth()
  const queryClient = useQueryClient()
  const [createOpen, setCreateOpen] = useState(false)
  const [revealed, setRevealed] = useState<RevealedPassword | null>(null)
  const [actionError, setActionError] = useState<string | null>(null)

  const usersQuery = useQuery({
    queryKey: USERS_KEY,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/admin/users')
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load users'))
      }
      return data
    },
    enabled: auth.isAdmin,
  })

  const updateUser = useMutation({
    mutationFn: async (input: { id: string; body: { role?: Role; isActive?: boolean } }) => {
      const { data, error } = await apiClient.PATCH('/api/v1/admin/users/{id}', {
        params: { path: { id: input.id } },
        body: input.body,
      })
      if (!data) {
        throw new Error(extractErrorMessage(error, 'Failed to update the user'))
      }
      return data
    },
    onSuccess: () => {
      setActionError(null)
      void queryClient.invalidateQueries({ queryKey: USERS_KEY })
    },
    onError: (e: Error) => setActionError(e.message),
  })

  const resetPassword = useMutation({
    mutationFn: async (user: AdminUser) => {
      const { data, error } = await apiClient.POST('/api/v1/admin/users/{id}/reset-password', {
        params: { path: { id: user.id } },
        body: {},
      })
      if (!data) {
        throw new Error(extractErrorMessage(error, 'Failed to reset the password'))
      }
      return data
    },
    onSuccess: (data) => {
      setActionError(null)
      if (data.temporaryPassword) {
        setRevealed({ email: data.user.email, password: data.temporaryPassword, reason: 'reset' })
      }
      void queryClient.invalidateQueries({ queryKey: USERS_KEY })
    },
    onError: (e: Error) => setActionError(e.message),
  })

  if (!auth.isAdmin) {
    return <FormError message="Only Admins can manage users." />
  }

  const users = usersQuery.data ?? []
  const me = auth.email

  return (
    <div className="space-y-4">
      <Card data-tour="admin.users">
        <CardHeader className="flex-row items-start justify-between gap-4 space-y-0">
          <div className="space-y-1.5">
            <CardTitle>User accounts</CardTitle>
            <CardDescription>
              Local accounts sign in with a password. A new or reset account must choose its own password at first
              sign-in. Disabling an account or resetting its password ends its sessions immediately.
            </CardDescription>
          </div>
          <Button onClick={() => setCreateOpen(true)}>
            <Plus className="h-4 w-4" />
            New user
          </Button>
        </CardHeader>
        <CardContent className="space-y-3">
          <FormError message={actionError ?? (usersQuery.isError ? (usersQuery.error as Error).message : null)} />
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>User</TableHead>
                <TableHead>Role</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Last sign-in</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {usersQuery.isPending && (
                <TableRow>
                  <TableCell colSpan={5} className="text-muted-foreground">
                    Loading…
                  </TableCell>
                </TableRow>
              )}
              {!usersQuery.isPending && users.length === 0 && (
                <TableRow>
                  <TableCell colSpan={5} className="text-muted-foreground">
                    No local users yet.
                  </TableCell>
                </TableRow>
              )}
              {users.map((user) => {
                const isSelf = user.email === me
                const busy = updateUser.isPending || resetPassword.isPending
                return (
                  <TableRow key={user.id}>
                    <TableCell>
                      <div className="font-medium">{user.displayName}</div>
                      <div className="text-xs text-muted-foreground">{user.email}</div>
                    </TableCell>
                    <TableCell>
                      <Select
                        aria-label={`Role of ${user.email}`}
                        className="h-8 w-28"
                        value={user.role}
                        disabled={busy}
                        onChange={(e) =>
                          updateUser.mutate({ id: user.id, body: { role: e.target.value as Role } })
                        }
                      >
                        {ROLES.map((role) => (
                          <option key={role} value={role}>
                            {role}
                          </option>
                        ))}
                      </Select>
                    </TableCell>
                    <TableCell className="space-x-1.5">
                      {user.isActive ? (
                        <Badge variant="outline">Active</Badge>
                      ) : (
                        <Badge variant="destructive">Disabled</Badge>
                      )}
                      {user.lockoutUntilUtc && <Badge variant="secondary">Locked</Badge>}
                      {user.mustChangePassword && <Badge variant="secondary">Must change password</Badge>}
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground">
                      {user.lastLoginAtUtc ? formatDateTime(user.lastLoginAtUtc) : 'Never'}
                    </TableCell>
                    <TableCell className="space-x-2 text-right">
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={busy || isSelf}
                        title={isSelf ? 'Use Change password for your own account' : 'Issue a new temporary password'}
                        onClick={() => {
                          if (window.confirm(`Reset the password of ${user.email}? Their sessions end immediately.`)) {
                            resetPassword.mutate(user)
                          }
                        }}
                      >
                        <KeyRound className="h-3.5 w-3.5" />
                        Reset password
                      </Button>
                      <Button
                        size="sm"
                        variant={user.isActive ? 'outline' : 'secondary'}
                        disabled={busy || (isSelf && user.isActive)}
                        title={isSelf && user.isActive ? 'You cannot disable your own account' : undefined}
                        onClick={() => updateUser.mutate({ id: user.id, body: { isActive: !user.isActive } })}
                      >
                        {user.isActive ? <UserX className="h-3.5 w-3.5" /> : <UserCheck className="h-3.5 w-3.5" />}
                        {user.isActive ? 'Disable' : 'Enable'}
                      </Button>
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      <CreateUserDialog
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        onCreated={(created) => {
          setCreateOpen(false)
          if (created.temporaryPassword) {
            setRevealed({ email: created.user.email, password: created.temporaryPassword, reason: 'created' })
          }
          void queryClient.invalidateQueries({ queryKey: USERS_KEY })
        }}
      />

      <Dialog
        open={revealed !== null}
        onClose={() => setRevealed(null)}
        title={revealed?.reason === 'reset' ? 'Password reset' : 'User created'}
        description="Give this temporary password to the user. It is shown only once and they must change it at first sign-in."
      >
        {revealed && (
          <div className="space-y-4">
            <div className="space-y-1.5">
              <p className="text-sm font-medium">{revealed.email}</p>
              <div className="flex items-center gap-2">
                <code className="flex-1 select-all rounded-md border bg-muted px-3 py-2 font-mono text-sm">
                  {revealed.password}
                </code>
                <Button
                  type="button"
                  variant="outline"
                  size="icon"
                  aria-label="Copy temporary password"
                  onClick={() => void navigator.clipboard?.writeText(revealed.password)}
                >
                  <Copy className="h-4 w-4" />
                </Button>
              </div>
            </div>
            <Button className="w-full" onClick={() => setRevealed(null)}>
              Done
            </Button>
          </div>
        )}
      </Dialog>
    </div>
  )
}

function CreateUserDialog({
  open,
  onClose,
  onCreated,
}: {
  open: boolean
  onClose: () => void
  onCreated: (created: components['schemas']['CreateAdminUserResponse']) => void
}) {
  const auth = useAuth()
  const minLength = Number(auth.config?.minPasswordLength ?? 12)
  const [email, setEmail] = useState('')
  const [displayName, setDisplayName] = useState('')
  const [role, setRole] = useState<Role>('Dev')
  const [temporaryPassword, setTemporaryPassword] = useState('')
  const [error, setError] = useState<string | null>(null)

  const create = useMutation({
    mutationFn: async () => {
      const { data, error: problem } = await apiClient.POST('/api/v1/admin/users', {
        body: {
          email,
          displayName,
          role,
          temporaryPassword: temporaryPassword ? temporaryPassword : null,
        },
      })
      if (!data) {
        throw new Error(extractErrorMessage(problem, 'Failed to create the user'))
      }
      return data
    },
    onSuccess: (data) => {
      setEmail('')
      setDisplayName('')
      setRole('Dev')
      setTemporaryPassword('')
      setError(null)
      onCreated(data)
    },
    onError: (e: Error) => setError(e.message),
  })

  function onSubmit(event: FormEvent) {
    event.preventDefault()
    setError(null)
    if (temporaryPassword && temporaryPassword.length < minLength) {
      setError(`A chosen temporary password must be at least ${minLength} characters.`)
      return
    }
    create.mutate()
  }

  return (
    <Dialog open={open} onClose={onClose} title="New user" description="Creates a local account that signs in with a password.">
      <form onSubmit={onSubmit} className="space-y-4" noValidate>
        <div className="space-y-1.5">
          <label htmlFor="nu-email" className="text-sm font-medium">
            Email
          </label>
          <Input id="nu-email" type="email" required value={email} onChange={(e) => setEmail(e.target.value)} />
        </div>
        <div className="space-y-1.5">
          <label htmlFor="nu-name" className="text-sm font-medium">
            Display name
          </label>
          <Input id="nu-name" required value={displayName} onChange={(e) => setDisplayName(e.target.value)} />
        </div>
        <div className="space-y-1.5">
          <label htmlFor="nu-role" className="text-sm font-medium">
            Role
          </label>
          <Select id="nu-role" value={role} onChange={(e) => setRole(e.target.value as Role)}>
            {ROLES.map((r) => (
              <option key={r} value={r}>
                {r}
              </option>
            ))}
          </Select>
        </div>
        <div className="space-y-1.5">
          <label htmlFor="nu-password" className="text-sm font-medium">
            Temporary password <span className="font-normal text-muted-foreground">(optional)</span>
          </label>
          <Input
            id="nu-password"
            type="password"
            autoComplete="new-password"
            placeholder="Leave empty to generate one"
            value={temporaryPassword}
            onChange={(e) => setTemporaryPassword(e.target.value)}
          />
        </div>
        <FormError message={error} />
        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" disabled={create.isPending || !email || !displayName}>
            {create.isPending ? 'Creating…' : 'Create user'}
          </Button>
        </div>
      </form>
    </Dialog>
  )
}
