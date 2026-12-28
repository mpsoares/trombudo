import { Activity, Building2, FolderGit2, GitPullRequest, Plug, Radio, ShieldCheck } from 'lucide-react'
import type { AdminSection } from '@/lib/router'

export interface AdminSectionItem {
  id: AdminSection
  label: string
  to: string
  icon: typeof ShieldCheck
}

export const ADMIN_SECTIONS: AdminSectionItem[] = [
  {
    id: 'company',
    label: 'Company',
    to: '/admin/company',
    icon: Building2,
  },
  {
    id: 'access',
    label: 'Access & Identity',
    to: '/admin/access',
    icon: ShieldCheck,
  },
  {
    id: 'projects',
    label: 'Repositories & Projects',
    to: '/admin/projects',
    icon: FolderGit2,
  },
  {
    id: 'feeds',
    label: 'Data Sources & Feeds',
    to: '/admin/feeds',
    icon: Radio,
  },
  {
    id: 'operations',
    label: 'Operations',
    to: '/admin/operations',
    icon: Activity,
  },
  {
    id: 'integrations',
    label: 'Integrations & System',
    to: '/admin/integrations',
    icon: Plug,
  },
  { id: 'ai-review', label: 'AI Review', to: '/admin/ai-review', icon: GitPullRequest },
]
