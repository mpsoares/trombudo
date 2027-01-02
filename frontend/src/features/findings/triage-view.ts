import type { components } from '@/api/schema'

type Schemas = components['schemas']

/** Everything that decides what the triage inbox shows. It lives in the URL, so a view can be shared and Back works. */
export interface TriageView {
  status: Schemas['FindingStatus'] | ''
  severity: Schemas['FindingSeverity'] | ''
  type: Schemas['FindingType'] | ''
  tier: Schemas['ProjectCriticalityTier'] | ''
  reachability: string
  scope: string
  ticket: 'all' | 'without' | 'with'
  isKev: boolean
  overdueSlaOnly: boolean
  fixableOnly: boolean
  minEpss: string
  groupId: string
  team: string
  origin: string
  vendor: string
  search: string
  page: number
}

export type PresetId = 'all-open' | 'kev' | 'overdue' | 'no-ticket' | 'fixable' | 'high-epss'

/** What a preset sets. Group, tier, team, origin, vendor and search narrow the scope and stay when a preset is chosen. */
const CLEAN = {
  status: 'Open', severity: '', type: '', reachability: '', scope: '', ticket: 'all',
  isKev: false, overdueSlaOnly: false, fixableOnly: false, minEpss: '',
} satisfies Partial<TriageView>

const PRESETS: Record<PresetId, Partial<TriageView>> = {
  'all-open': {},
  kev: { isKev: true },
  overdue: { status: '', overdueSlaOnly: true },
  'no-ticket': { ticket: 'without' },
  fixable: { fixableOnly: true },
  'high-epss': { minEpss: '0.5' },
}

const DEFAULT: TriageView = { ...CLEAN, tier: '', groupId: '', team: '', origin: '', vendor: '', search: '', page: 1 }

/** A preset starts from a clean slate: a leftover reachability filter would hide the KEV findings it is meant to show. */
export function presetFilters(id: PresetId): Partial<TriageView> {
  return { ...CLEAN, ...PRESETS[id] }
}

export function activePreset(view: TriageView): PresetId | undefined {
  return (Object.keys(PRESETS) as PresetId[]).find((id) =>
    Object.entries(presetFilters(id)).every(([key, value]) => view[key as keyof TriageView] === value))
}

/** Filters that are set, without the search text, which is always visible. */
export function filterCount(view: TriageView): number {
  return (Object.keys(DEFAULT) as (keyof TriageView)[])
    .filter((key) => key !== 'search' && key !== 'page' && view[key] !== DEFAULT[key]).length
}

// Values outside these lists are ignored: the URL is typed by people and kept in old links.
const ALLOWED = {
  status: ['Open', 'Suppressed', 'Resolved'],
  severity: ['Critical', 'High', 'Medium', 'Low', 'Unknown'],
  type: ['Vulnerability', 'License'],
  tier: ['Tier1', 'Tier2', 'Tier3', 'Experimental'],
  ticket: ['without', 'with'],
  origin: ['first-party', 'third-party'],
} satisfies { [K in keyof TriageView]?: readonly Exclude<TriageView[K], '' | 'all'>[] }

const FLAGS = ['isKev', 'overdueSlaOnly', 'fixableOnly'] as const
const TEXTS = ['reachability', 'scope', 'minEpss', 'team', 'vendor', 'search'] as const

export function parseTriageView(urlSearch: string): TriageView {
  const params = new URLSearchParams(urlSearch)
  const preset = params.get('preset')
  const view: Record<string, unknown> = {
    ...DEFAULT,
    ...(preset && Object.hasOwn(PRESETS, preset) ? PRESETS[preset as PresetId] : {}),
  }
  if (params.get('status') === 'all') view.status = ''
  for (const [key, values] of Object.entries(ALLOWED)) {
    const value = params.get(key)
    if (value && (values as readonly string[]).includes(value)) view[key] = value
  }
  for (const key of FLAGS) if (params.has(key)) view[key] = params.get(key) === 'true'
  for (const key of TEXTS) if (params.has(key)) view[key] = params.get(key)
  const groupId = params.get('groupId') ?? ''
  if (/^[0-9a-f-]{36}$/i.test(groupId)) view.groupId = groupId
  const page = Number(params.get('page'))
  if (Number.isInteger(page) && page > 0) view.page = page
  return view as unknown as TriageView
}

/** Only what differs from the default view, so an unfiltered inbox stays at /findings. */
export function triageUrl(view: Partial<TriageView>): string {
  const params = new URLSearchParams()
  for (const [key, value] of Object.entries(view)) {
    if (value === undefined || value === DEFAULT[key as keyof TriageView]) continue
    params.set(key, key === 'status' && value === '' ? 'all' : String(value))
  }
  const query = params.toString()
  return query ? `/findings?${query}` : '/findings'
}
