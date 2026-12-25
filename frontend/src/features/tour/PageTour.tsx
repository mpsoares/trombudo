import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from 'react'
import { ArrowLeft, ArrowRight, X } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { currentStep, placeCard, presentSteps, spotlight, type Box } from './tour-engine'
import type { Tour } from './tour-types'

/** The element of a section, or null when the page does not show it now. */
function findSection(id: string): HTMLElement | null {
  const elements = document.querySelectorAll<HTMLElement>(`[data-tour="${id}"]`)
  return Array.from(elements).find((element) => element.getClientRects().length > 0) ?? null
}

function headerBottom(): number {
  return document.querySelector('header')?.getBoundingClientRect().bottom ?? 0
}

interface Screen {
  present: ReadonlySet<string>
  light: Box | null
  card: { top: number; left: number }
}

/**
 * Walks through the sections of a page, one card at a time. It is a modal dialog over the page, so the page behind cannot be
 * clicked while a section is explained: a tour never changes anything.
 */
export function PageTour({ title, tour, onClose }: { title: string; tour: Tour; onClose: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null)
  const card = useRef<HTMLDivElement>(null)
  const nextButton = useRef<HTMLButtonElement>(null)
  const titleId = useId()
  const [chosen, setChosen] = useState<string | null>(null)
  const [screen, setScreen] = useState<Screen>({ present: new Set(), light: null, card: { top: 0, left: 0 } })

  const steps = presentSteps(tour.steps, screen.present)
  const id = currentStep(tour.steps, screen.present, chosen)
  const index = steps.findIndex((step) => step.id === id)
  const step = steps[index]
  const last = index === steps.length - 1

  const measure = useCallback(() => {
    const present = new Set(tour.steps.filter((s) => findSection(s.id)).map((s) => s.id))
    // Not window.innerHeight: on a phone it grows when a page is wider than the screen, which would put the card out of sight.
    const { clientWidth: width, clientHeight: height } = document.documentElement
    const viewport = { width, height }
    const section = id === null ? null : findSection(id)
    const light = section && spotlight(section.getBoundingClientRect(), viewport, headerBottom())
    const size = { width: card.current!.offsetWidth, height: card.current!.offsetHeight }
    setScreen({ present, light, card: placeCard(light, size, viewport) })
  }, [tour, id])

  // A layout effect, because its cleanup runs while the element is still in the page. close() needs that to restore focus.
  useLayoutEffect(() => {
    const element = dialog.current!
    element.showModal()
    nextButton.current?.focus()
    return () => element.close()
  }, [])

  useLayoutEffect(() => {
    const section = id === null ? null : findSection(id)
    // The section goes to the top, under the page header, which leaves the most room for the card below it.
    if (section) window.scrollBy({ top: section.getBoundingClientRect().top - headerBottom() - 16, behavior: 'instant' })
    measure()
    window.addEventListener('scroll', measure, { passive: true })
    window.addEventListener('resize', measure)
    // Sections come and go while data loads, and the card is higher or lower with each text.
    const observer = new ResizeObserver(measure)
    observer.observe(document.getElementById('main')!)
    observer.observe(card.current!)
    return () => {
      window.removeEventListener('scroll', measure)
      window.removeEventListener('resize', measure)
      observer.disconnect()
    }
  }, [id, measure])

  const back = () => {
    if (index < 0) return
    setChosen(steps[index - 1]?.id ?? null)
    // Back is disabled on the introduction, and a disabled button drops the focus.
    if (index === 0) nextButton.current?.focus()
  }
  const next = () => (last ? onClose() : setChosen(steps[index + 1]!.id))

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'ArrowRight' && !last) next()
      else if (e.key === 'ArrowLeft') back()
      else return
      e.preventDefault()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  })

  return (
    <dialog
      ref={dialog}
      aria-labelledby={titleId}
      className="fixed inset-0 m-0 h-dvh max-h-none w-full max-w-none overflow-hidden bg-transparent backdrop:bg-transparent"
      onCancel={(e) => {
        e.preventDefault()
        onClose()
      }}
      onKeyDown={(e) => {
        // Chrome closes a dialog on a second Escape even when cancel was prevented, so stop the key itself.
        if (e.key === 'Escape') {
          e.preventDefault()
          onClose()
        }
      }}
    >
      {/* The shadow darkens everything except the section. Without a section it darkens the whole page. */}
      <div
        aria-hidden
        className="pointer-events-none fixed rounded-lg shadow-[0_0_0_200vmax_rgb(0_0_0/0.5)] ring-2 ring-primary"
        style={screen.light ?? { top: 0, left: 0, width: 0, height: 0 }}
      />
      <div
        ref={card}
        className="fixed flex max-h-[calc(100dvh-1.5rem)] w-[min(24rem,calc(100vw-1.5rem))] flex-col rounded-lg border bg-card text-card-foreground shadow-lg"
        style={screen.card}
      >
        <div className="flex items-start justify-between gap-3 px-4 pt-4">
          <h2 id={titleId} className="font-semibold leading-snug">{step ? step.title : title}</h2>
          <Button type="button" variant="ghost" size="icon" aria-label="Close tour" className="-mr-1.5 -mt-1.5 h-8 w-8 shrink-0" onClick={onClose}>
            <X className="h-4 w-4" />
          </Button>
        </div>
        <div aria-live="polite" className="min-h-0 space-y-2.5 overflow-y-auto px-4 pb-1 pt-2 text-sm">
          {step ? (
            <>
              <p>{step.shows}</p>
              <p><strong className="font-medium">How to read it.</strong> {step.read}</p>
              <p><strong className="font-medium">What you can do.</strong> {step.act}</p>
            </>
          ) : (
            <>
              <p>{tour.about}</p>
              <p className="text-muted-foreground">
                {steps.length > 0
                  ? 'The tour only explains. It changes nothing on this page. Use the buttons or the arrow keys, and Esc to close.'
                  : 'None of its sections are on screen now, for example because data is still loading or your role cannot see them.'}
              </p>
            </>
          )}
        </div>
        <div className="flex items-center justify-between gap-3 p-4 pt-3">
          <span className="text-xs tabular-nums text-muted-foreground">{step && `${index + 1} of ${steps.length}`}</span>
          <div className="flex gap-2">
            {step && <Button type="button" size="sm" variant="outline" onClick={back}><ArrowLeft />Back</Button>}
            <Button ref={nextButton} type="button" size="sm" onClick={next}>
              {last ? 'Done' : step ? 'Next' : 'Start'}{!last && <ArrowRight />}
            </Button>
          </div>
        </div>
      </div>
    </dialog>
  )
}
