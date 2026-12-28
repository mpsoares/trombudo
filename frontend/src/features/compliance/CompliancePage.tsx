import { Lock } from 'lucide-react'
import { Card, CardContent } from '@/components/ui/card'
import { EmailWarning } from '@/features/integrations/EmailWarning'
import { useAuth } from '@/lib/auth-context'
import { Link, useUrlParam } from '@/lib/router'
import { cn } from '@/lib/utils'
import { CasePage } from './CasePage'
import { CasesTab } from './CasesTab'
import { ProductsTab } from './ProductsTab'
import { ReleasesTab } from './ReleasesTab'
import { SignalsTab } from './SignalsTab'

const TABS = [
  { id: 'signals', label: 'Exploited vulnerabilities' },
  { id: 'cases', label: 'Cases' },
  { id: 'products', label: 'Products' },
  { id: 'releases', label: 'Releases' },
] as const

export function CompliancePage() {
  const auth = useAuth()
  const [tab] = useUrlParam('tab')
  const [caseId] = useUrlParam('case')

  if (!auth.canDecideAppSec) {
    return (
      <Card>
        <CardContent className="flex flex-col items-center justify-center gap-3 py-14 text-center">
          <Lock className="h-10 w-10 text-muted-foreground/60" />
          <p className="text-base font-semibold">AppSec Auditor, Auditor or Admin Role Required</p>
          <p className="max-w-md text-sm text-muted-foreground">Exploited vulnerabilities and cases are handled by AppSec Auditors, Auditors and Admins.</p>
        </CardContent>
      </Card>
    )
  }

  const current = caseId ? 'cases' : (TABS.find((t) => t.id === tab)?.id ?? 'signals')
  const warning = <EmailWarning link={auth.isAdmin && <Link to="/admin/integrations" className="text-primary hover:underline">Open the e-mail contacts</Link>} />
  return (
    <div className="space-y-6">
      {!caseId && warning}
      <nav data-tour="compliance.tabs" aria-label="Compliance views" className="inline-flex max-w-full flex-wrap rounded-md border bg-muted/40 p-0.5">
        {TABS.map((t) => (
          <Link key={t.id} to={`/compliance?tab=${t.id}`} aria-current={current === t.id ? 'page' : undefined}
            className={cn('rounded px-3 py-1.5 text-sm font-medium transition-colors', current === t.id ? 'bg-background shadow-xs' : 'text-muted-foreground hover:text-foreground')}>
            {t.label}
          </Link>
        ))}
      </nav>
      {caseId ? <CasePage key={caseId} id={caseId} /> : current === 'cases' ? <CasesTab /> : current === 'products' ? <ProductsTab /> : current === 'releases' ? <ReleasesTab /> : <SignalsTab />}
      {/* On a case, the deadline comes first. */}
      {caseId && warning}
    </div>
  )
}
