import { useEffect } from 'react'
import { availablePage } from './review-state'

export function usePageRecovery(
  page: number,
  setPage: (next: number) => void,
  pageSize: number,
  total: number | string | undefined,
) {
  const next = availablePage(page, pageSize, total)
  useEffect(() => {
    if (next !== page) setPage(next)
  }, [page, next, setPage])
  return next !== page
}
