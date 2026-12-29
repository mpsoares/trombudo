type SearchFields = { search: string; license: string }

export function hasUnappliedSearch(input: SearchFields, applied: SearchFields) {
  return input.search.trim() !== applied.search || input.license.trim() !== applied.license
}

export function availablePage(page: number, pageSize: number, total: number | string | undefined) {
  if (total === undefined) return page
  return Math.min(page, Math.max(1, Math.ceil(Number(total) / pageSize)))
}
