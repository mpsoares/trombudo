import { Truck } from 'lucide-react'
import type { components } from '@/api/schema'
import { Badge } from '@/components/ui/badge'

/** Marks a project whose software a vendor makes. Shows nothing for the company's own projects. */
export function VendorBadge({ project }: {
  project: { origin?: components['schemas']['ProjectOrigin'] | null; vendorName?: string | null; vendorProductVersion?: string | null }
}) {
  if (project.origin !== 'ThirdParty') return null
  return (
    <Badge variant="outline" className="gap-1 border-violet-200 bg-violet-50 text-violet-800">
      <Truck className="h-3 w-3" />
      {project.vendorName || 'Third party'}
      {project.vendorProductVersion && ` · ${project.vendorProductVersion}`}
    </Badge>
  )
}
