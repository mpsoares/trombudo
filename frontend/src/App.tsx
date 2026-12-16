import { useQuery } from '@tanstack/react-query'
import { ShieldCheck } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { apiClient } from '@/lib/api-client'

export function App() {
  const healthQuery = useQuery({
    queryKey: ['health'],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/health')
      if (error || !data) {
        throw new Error('Backend health check failed')
      }
      return data
    },
  })

  const meQuery = useQuery({
    queryKey: ['auth', 'me'],
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/auth/me')
      if (error || !data) {
        throw new Error('Failed to load authenticated user')
      }
      return data
    },
  })

  return (
    <main className="mx-auto flex min-h-screen max-w-3xl flex-col justify-center gap-6 p-6">
      <div className="flex items-center gap-3">
        <ShieldCheck className="h-8 w-8 text-primary" />
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Tromba Portal</h1>
          <p className="text-sm text-muted-foreground">
            Dependency, vulnerability, and license governance platform
          </p>
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Platform Status</CardTitle>
          <CardDescription>
            Phase 0 foundation verified against the generated OpenAPI client.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          <div className="flex items-center justify-between">
            <span className="text-muted-foreground">API Health</span>
            {healthQuery.isPending ? (
              <Badge variant="secondary">Checking…</Badge>
            ) : healthQuery.isError ? (
              <Badge variant="destructive">Unavailable</Badge>
            ) : (
              <Badge>
                {healthQuery.data.status} ({healthQuery.data.database})
              </Badge>
            )}
          </div>

          <div className="flex items-center justify-between">
            <span className="text-muted-foreground">Current Session</span>
            {meQuery.isPending ? (
              <Badge variant="secondary">Loading…</Badge>
            ) : meQuery.isError ? (
              <Badge variant="outline">Not signed in</Badge>
            ) : (
              <div className="flex items-center gap-2">
                <span>{meQuery.data.user}</span>
                {meQuery.data.roles.map((role) => (
                  <Badge key={role} variant="secondary">
                    {role}
                  </Badge>
                ))}
              </div>
            )}
          </div>
        </CardContent>
      </Card>
    </main>
  )
}
