import type { TourStep } from './tour-types.ts'

export interface Box {
  top: number
  left: number
  width: number
  height: number
}

export interface Size {
  width: number
  height: number
}

/** Space around the lit section, between the section and the card, and between the card and the edge of the screen. */
const MARGIN = 6
const GAP = 12

/** The steps whose section is on the page, in the order of the texts. Tabs, roles and missing data need no other rule. */
export function presentSteps(all: readonly TourStep[], present: ReadonlySet<string>): readonly TourStep[] {
  return all.filter((step) => present.has(step.id))
}

/**
 * The step to show, or null for the introduction. A section can go away while the tour is open, for example when its data is
 * loaded again. The next section then takes over, or the one before it when nothing follows.
 */
export function currentStep(all: readonly TourStep[], present: ReadonlySet<string>, id: string | null): string | null {
  if (id === null || present.has(id)) return id
  const lost = all.findIndex((step) => step.id === id)
  const next = all.slice(lost + 1).find((step) => present.has(step.id))
  return (next ?? all.slice(0, lost).filter((step) => present.has(step.id)).at(-1))?.id ?? null
}

/** The part of the screen to light: the section with a small margin, cut at the page header and the edges of the screen. */
export function spotlight(section: Box, viewport: Size, headerBottom: number): Box | null {
  const top = Math.max(section.top - MARGIN, headerBottom)
  const left = Math.max(section.left - MARGIN, 0)
  const width = Math.min(section.left + section.width + MARGIN, viewport.width) - left
  const height = Math.min(section.top + section.height + MARGIN, viewport.height) - top
  return width > 0 && height > 0 ? { top, left, width, height } : null
}

/**
 * Below the section, else above it, else to its right or left. A section that fills the screen gets the bottom
 * right corner, or the top when that corner would hide most of the section.
 */
export function placeCard(light: Box | null, card: Size, viewport: Size): { top: number; left: number } {
  const lastTop = viewport.height - card.height - GAP
  const lastLeft = viewport.width - card.width - GAP
  const clamp = (value: number, last: number) => Math.max(GAP, Math.min(value, last))
  if (!light) return { top: clamp((viewport.height - card.height) / 2, lastTop), left: clamp((viewport.width - card.width) / 2, lastLeft) }

  const below = light.top + light.height + GAP
  const above = light.top - card.height - GAP
  const right = light.left + light.width + GAP
  const left = light.left - card.width - GAP
  if (below <= lastTop) return { top: below, left: clamp(light.left, lastLeft) }
  if (above >= GAP) return { top: above, left: clamp(light.left, lastLeft) }
  if (right <= lastLeft) return { top: clamp(light.top, lastTop), left: right }
  if (left >= GAP) return { top: clamp(light.top, lastTop), left }
  const corner = { top: clamp(lastTop, lastTop), left: clamp(lastLeft, lastLeft) }
  const hidden = overlap(light, { ...corner, ...card }) / (light.width * light.height)
  return hidden > 2 / 3 ? { ...corner, top: GAP } : corner
}

function overlap(a: Box, b: Box): number {
  const width = Math.min(a.left + a.width, b.left + b.width) - Math.max(a.left, b.left)
  const height = Math.min(a.top + a.height, b.top + b.height) - Math.max(a.top, b.top)
  return Math.max(0, width) * Math.max(0, height)
}

/** The tours this user has opened, from browser storage. Anything unreadable counts as none. */
export function takenTours(stored: string | null): string[] {
  try {
    const value: unknown = JSON.parse(stored ?? '[]')
    return Array.isArray(value) ? value.filter((key) => typeof key === 'string') : []
  } catch {
    return []
  }
}
