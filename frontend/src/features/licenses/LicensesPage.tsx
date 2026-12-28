import { IdentificationRules } from '@/features/licenses/IdentificationRules'
import { LicenseInventory } from '@/features/licenses/LicenseInventory'
import { LicensePoliciesPage } from '@/features/licenses/LicensePoliciesPage'
import { PackageApprovals } from '@/features/licenses/PackageApprovals'
import { useUrlParam } from '@/lib/router'
import { cn } from '@/lib/utils'

type LicensesView = 'policies' | 'approvals' | 'rules' | 'inventory'

const VIEWS: Array<{ id: LicensesView; label: string }> = [
  { id: 'policies', label: 'Policies' },
  { id: 'approvals', label: 'Package approvals' },
  { id: 'rules', label: 'Identification rules' },
  { id: 'inventory', label: 'Inventory & curation' },
]

export function LicensesPage() {
  const [param, setView] = useUrlParam('view')
  const view: LicensesView = VIEWS.find((v) => v.id === param)?.id ?? 'policies'

  return (
    <div className="space-y-4">
      <div data-tour="licenses.tabs" role="tablist" aria-label="License views" className="inline-flex max-w-full flex-wrap rounded-md border bg-muted/40 p-0.5">
        {VIEWS.map((v) => (
          <button
            key={v.id}
            type="button"
            role="tab"
            aria-selected={view === v.id}
            onClick={() => setView(v.id)}
            className={cn(
              'rounded px-3 py-1.5 text-sm font-medium transition-colors',
              view === v.id ? 'bg-background shadow-xs' : 'text-muted-foreground hover:text-foreground',
            )}
          >
            {v.label}
          </button>
        ))}
      </div>

      {view === 'policies' && <LicensePoliciesPage />}
      {view === 'approvals' && <PackageApprovals />}
      {view === 'rules' && <IdentificationRules />}
      {view === 'inventory' && <LicenseInventory />}
    </div>
  )
}
