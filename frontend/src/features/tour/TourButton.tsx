import { useEffect, useState } from 'react'
import { CircleHelp } from 'lucide-react'
import { useAuth } from '@/lib/auth-context'
import { useRouter } from '@/lib/router'
import { PageTour } from './PageTour'
import { takenTours } from './tour-engine'
import { tourFor, tourKey } from './tours'

/** Opens the tour of the current page. It never opens by itself: a dot marks a page whose tour this user has not opened yet. */
export function TourButton({ pageTitle }: { pageTitle: string }) {
  const { route, pathname, search } = useRouter()
  const storageKey = `tromba-tours-taken:${useAuth().user ?? ''}`
  const [open, setOpen] = useState(false)

  // Going to another page with the browser's Back button ends the tour.
  useEffect(() => setOpen(false), [pathname, search])

  const tour = tourFor(route)
  if (!tour) return null
  const key = tourKey(route, search)
  const taken = takenTours(localStorage.getItem(storageKey))
  const isNew = !taken.includes(key)

  return (
    <>
      <button
        type="button"
        title={isNew ? 'Explains every section of this page. You have not taken it yet.' : 'Explains every section of this page.'}
        className="relative inline-flex h-8 items-center gap-1.5 rounded-md border bg-background px-2.5 text-xs font-medium hover:bg-accent hover:text-accent-foreground"
        onClick={() => {
          if (isNew) localStorage.setItem(storageKey, JSON.stringify([...taken, key]))
          setOpen(true)
        }}
      >
        <CircleHelp className="h-4 w-4" />
        Tour this page
        {isNew && <span aria-hidden className="absolute -right-1 -top-1 h-2.5 w-2.5 rounded-full border-2 border-card bg-primary" />}
      </button>
      {open && <PageTour title={pageTitle} tour={tour} onClose={() => setOpen(false)} />}
    </>
  )
}
