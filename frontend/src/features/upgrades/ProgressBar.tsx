import { cn } from '@/lib/utils'

/** Completion bar. A missing percent means there is nothing to measure yet. */
export function ProgressBar({ percent, label, className }: { percent: number | null; label: string; className?: string }) {
  return (
    <div
      role="progressbar"
      aria-label={label}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={percent ?? undefined}
      className={cn('h-2 w-full overflow-hidden rounded-full bg-muted', className)}
    >
      <div
        className={cn('h-full rounded-full transition-all', percent === 100 ? 'bg-emerald-500' : 'bg-primary')}
        style={{ width: `${percent ?? 0}%` }}
      />
    </div>
  )
}
