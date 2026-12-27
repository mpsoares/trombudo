import { useEffect, useState, type ReactNode } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { apiClient } from '@/lib/api-client'
import { problemMessage, stepStateText, timeLeft, type CraCase, type CraStepState } from './cra'

export const caseLink = (id: string) => `/compliance?tab=cases&case=${id}`

type Answer<T> = { data?: T; error?: unknown }

export async function unwrap<T>(call: Promise<Answer<T>>): Promise<T> {
  const { data, error } = await call
  if (data === undefined) throw new Error(problemMessage(error))
  return data
}

export function useProducts(enabled = true) {
  return useQuery({ queryKey: ['products'], enabled, queryFn: () => unwrap(apiClient.GET('/api/v1/products')) })
}

/** What shows cases or depends on them. */
export function useRefreshCompliance() {
  const queryClient = useQueryClient()
  return () => {
    for (const key of ['cra-cases', 'cra-case', 'cra-draft', 'products', 'releases', 'release-findings', 'exploitation-signals', 'notifications']) {
      void queryClient.invalidateQueries({ queryKey: [key] })
    }
  }
}

/** Saves one change of a case. The page then shows the answer, so it never waits for a second request. */
export function useCaseChange(onSaved: (item: CraCase) => void) {
  const queryClient = useQueryClient()
  const refresh = useRefreshCompliance()
  return useMutation({
    mutationFn: (call: () => Promise<Answer<CraCase>>) => unwrap(call()),
    onSuccess: (item) => {
      queryClient.setQueryData(['cra-case', item.id], item)
      refresh()
      onSaved(item)
    },
  })
}

/** The current time, so that the time left does not stand still on an open page. */
export function useNow(): number {
  const [now, setNow] = useState(Date.now)
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 20_000)
    return () => clearInterval(timer)
  }, [])
  return now
}

const STATE_CLASSES: Partial<Record<CraStepState, string>> = {
  Overdue: 'border-red-200 bg-red-100 text-red-800',
  CheckMeasureTime: 'border-red-200 bg-red-100 text-red-800',
  DoneLate: 'border-amber-200 bg-amber-50 text-amber-800',
  Open: 'border-amber-200 bg-amber-50 text-amber-800',
  Done: 'border-emerald-200 bg-emerald-50 text-emerald-800',
}

export function StepBadge({ state, deadline }: { state: CraStepState; deadline: string | null }) {
  return <Badge variant="outline" className={STATE_CLASSES[state]}>{stepStateText(state, deadline)}</Badge>
}

export function TimeLeft({ deadline }: { deadline: string }) {
  const now = useNow()
  return <span className={Date.parse(deadline) < now ? 'font-semibold text-destructive' : 'font-semibold'}>{timeLeft(deadline, now)}</span>
}

export function Loading() {
  return <p role="status" className="py-10 text-center text-sm text-muted-foreground">Loading…</p>
}

export function ErrorText({ error }: { error: Error | null }) {
  return error && <p role="alert" className="text-sm text-destructive">{error.message}</p>
}

export function FormButtons({ onClose, pending, disabled, children }: { onClose: () => void; pending: boolean; disabled?: boolean; children: ReactNode }) {
  return (
    <div className="flex justify-end gap-2">
      <Button type="button" variant="outline" onClick={onClose}>Cancel</Button>
      <Button type="submit" disabled={pending || disabled}>{pending ? 'Saving…' : children}</Button>
    </div>
  )
}

export function TimeZoneHint({ children }: { children?: ReactNode }) {
  return <>{children} Your time zone: {Intl.DateTimeFormat().resolvedOptions().timeZone}.</>
}
