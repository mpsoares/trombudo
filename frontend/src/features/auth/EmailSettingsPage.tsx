import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AuthLayout, FormError } from '@/features/auth/AuthLayout'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { Link } from '@/lib/router'

const KEY = ['email-settings'] as const

/** Which e-mails the signed-in user gets about work in the portal. */
export function EmailSettingsPage() {
  const auth = useAuth()
  const queryClient = useQueryClient()
  const settings = useQuery({
    queryKey: KEY,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/auth/email-settings')
      if (!data) throw new Error(extractErrorMessage(error, 'Could not load your e-mail settings'))
      return data
    },
  })
  const save = useMutation({
    mutationFn: async (reviews: boolean) => {
      const { error, response } = await apiClient.PUT('/api/v1/auth/email-settings', { body: { reviews } })
      if (!response.ok) throw new Error(extractErrorMessage(error, 'Could not save your e-mail settings'))
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['email-status'] })
      return queryClient.invalidateQueries({ queryKey: KEY })
    },
  })

  return (
    <AuthLayout title="Your e-mails" description="E-mails about your account, such as a new password, always come.">
      {settings.isPending && <p role="status" className="text-sm text-muted-foreground">Loading…</p>}
      {settings.data && !settings.data.emailReady && (
        <p className="text-sm text-muted-foreground">The portal cannot send e-mail at the moment. Your choice counts once it can.</p>
      )}
      {settings.data && !auth.isAuditor && (
        <p className="text-sm text-muted-foreground">There is nothing to choose yet. Only Auditors and Admins get e-mails about work in the portal.</p>
      )}
      {settings.data && auth.isAuditor && (
        <label className="flex items-start gap-3 text-sm">
          <input
            type="checkbox"
            className="mt-0.5 h-4 w-4 accent-primary"
            checked={save.isPending ? save.variables : settings.data.reviews}
            disabled={save.isPending}
            onChange={(e) => save.mutate(e.target.checked)}
          />
          <span>
            <span className="font-medium">Requests and licenses to review</span>
            <span className="block text-muted-foreground">
              New suppression requests, at most once an hour. Licenses that no rule approves or denies, at most once a day.
            </span>
          </span>
        </label>
      )}
      {save.isSuccess && <p role="status" className="text-sm text-muted-foreground">Saved.</p>}
      <FormError message={(settings.error ?? save.error)?.message ?? null} />
      <Link to="/dashboard" className="block text-sm text-muted-foreground underline-offset-4 hover:underline">Back to the portal</Link>
    </AuthLayout>
  )
}
