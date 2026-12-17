import { useState } from 'react'
import { LicenseInventory } from '@/features/licenses/LicenseInventory'
import { LicensePoliciesPage } from '@/features/licenses/LicensePoliciesPage'
import { cn } from '@/lib/utils'

type LicensesView = 'policies' | 'inventory'

const VIEWS: Array<{ id: LicensesView; label: string }> = [
  { id: 'policies', label: 'Policies' },
  { id: 'inventory', label: 'Inventory & curation' },
]

export function LicensesPage() {
  const [view, setView] = useState<LicensesView>('policies')

  return (
    <div className="space-y-4">
      <div role="tablist" aria-label="License views" className="inline-flex rounded-md border bg-muted/40 p-0.5">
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

      {view === 'policies' ? <LicensePoliciesPage /> : <LicenseInventory />}
    </div>
  )
}
