import { useEffect, useId, useRef, type ReactNode } from 'react'

/** The dialog of the browser: it keeps the focus inside, and Escape closes it unless it holds something that is shown only once. */
export function Dialog({ title, onClose, keepOpen, children }: { title: string; onClose: () => void; keepOpen?: boolean; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null)
  const titleId = useId()
  useEffect(() => {
    const dialog = ref.current
    dialog?.showModal()
    // The browser would choose the first field, also a read-only one.
    dialog?.querySelector<HTMLElement>('[data-focus-first]')?.focus()
    return () => dialog?.close()
  }, [])
  return (
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      onCancel={(event) => {
        event.preventDefault()
        if (!keepOpen) onClose()
      }}
      // A browser closes on a second Escape without asking.
      onKeyDown={(event) => keepOpen && event.key === 'Escape' && event.preventDefault()}
      className="m-auto w-full max-w-lg space-y-4 rounded-lg border bg-card p-6 text-card-foreground shadow-lg backdrop:bg-black/50"
    >
      <h2 id={titleId} className="text-lg font-semibold">
        {title}
      </h2>
      {children}
    </dialog>
  )
}
