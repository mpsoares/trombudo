import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { components } from '@/api/schema'
import { AuthLayout, FormError } from '@/features/auth/AuthLayout'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { useAuth } from '@/lib/auth-context'
import { Link } from '@/lib/router'

const KEY = ['email-settings'] as const
type EmailSettingsPatch = components['schemas']['EmailSettingsRequest']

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
    mutationFn: async (patch: EmailSettingsPatch) => {
      const { error, response } = await apiClient.PUT('/api/v1/auth/email-settings', { body: patch })
      if (!response.ok) throw new Error(extractErrorMessage(error, 'Could not save your e-mail settings'))
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['email-status'] })
      return queryClient.invalidateQueries({ queryKey: KEY })
    },
  })

  const isChecked = (field: 'reviews' | 'decisions' | 'reports'): boolean => {
    const pending = save.isPending ? save.variables?.[field] : undefined
    return typeof pending === 'boolean' ? pending : Boolean(settings.data?.[field])
  }

  return (
    <AuthLayout title="Your e-mails" description="E-mails about your account, such as a new password, always come.">
      {settings.isPending && <p role="status" className="text-sm text-muted-foreground">Loading…</p>}
      {settings.data && !settings.data.emailReady && (
        <p className="text-sm text-muted-foreground">The portal cannot send e-mail at the moment. Your choice counts once it can.</p>
      )}
      {settings.data && (
        <div className="space-y-4">
          {auth.isAnyAuditor && (
            <label className="flex items-start gap-3 text-sm">
              <input
                type="checkbox"
                className="mt-0.5 h-4 w-4 accent-primary"
                checked={isChecked('reviews')}
                disabled={save.isPending}
                onChange={(e) => save.mutate({ reviews: e.target.checked })}
              />
              <span>
                <span className="font-medium">Requests and licenses to review</span>
                <span className="block text-muted-foreground">
                  {auth.canDecideLicenses
                    ? 'New suppression requests, at most once an hour. Licenses that no rule approves or denies, at most once a day.'
                    : 'New suppression requests, at most once an hour.'}
                </span>
              </span>
            </label>
          )}
          <label className="flex items-start gap-3 text-sm">
            <input
              type="checkbox"
              className="mt-0.5 h-4 w-4 accent-primary"
              checked={isChecked('decisions')}
              disabled={save.isPending}
              onChange={(e) => save.mutate({ decisions: e.target.checked })}
            />
            <span>
              <span className="font-medium">Decisions on my requests</span>
              <span className="block text-muted-foreground">
                When someone approves or rejects your suppression requests, at most once every 15 minutes.
              </span>
            </span>
          </label>
          <label className="flex items-start gap-3 text-sm">
            <input
              type="checkbox"
              className="mt-0.5 h-4 w-4 accent-primary"
              checked={isChecked('reports')}
              disabled={save.isPending}
              onChange={(e) => save.mutate({ reports: e.target.checked })}
            />
            <span>
              <span className="font-medium">My reports</span>
              <span className="block text-muted-foreground">
                When a report you requested fails, or takes more than two minutes to finish.
              </span>
            </span>
          </label>
        </div>
      )}
      {save.isSuccess && <p role="status" className="text-sm text-muted-foreground">Saved.</p>}
      <FormError message={(settings.error ?? save.error)?.message ?? null} />
      <Link to="/dashboard" className="block text-sm text-muted-foreground underline-offset-4 hover:underline">Back to the portal</Link>
    </AuthLayout>
  )
}
