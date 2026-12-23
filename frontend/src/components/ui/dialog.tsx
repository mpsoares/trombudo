import { useId, useLayoutEffect, useRef, type ReactNode } from 'react'
import { X } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'

interface DialogProps {
  open: boolean
  onClose: () => void
  title: string
  description?: string
  children: ReactNode
  className?: string
}

export function Dialog({ open, ...props }: DialogProps) {
  return open ? <OpenDialog {...props} /> : null
}

/**
 * A native modal dialog: the browser keeps focus inside, makes the page behind it inert and gives focus back on close.
 * The caller decides whether it closes, so Escape only asks. Do not use autoFocus inside: it moves focus before the dialog
 * opens, and the browser then no longer knows where to return it.
 */
function OpenDialog({ onClose, title, description, children, className }: Omit<DialogProps, 'open'>) {
  const dialog = useRef<HTMLDialogElement>(null)
  const body = useRef<HTMLDivElement>(null)
  const titleId = useId()
  const descriptionId = useId()

  // A layout effect, because its cleanup runs while the element is still in the page. close() needs that to restore focus.
  useLayoutEffect(() => {
    const element = dialog.current!
    element.showModal()
    // The browser would start on the close button. Start on the first field, or on the first button when there is none.
    const first = body.current?.querySelector<HTMLElement>('input:enabled, select:enabled, textarea:enabled')
      ?? body.current?.querySelector<HTMLElement>('button:enabled')
    first?.focus()
    return () => element.close()
  }, [])

  return (
    <dialog
      ref={dialog}
      aria-labelledby={titleId}
      aria-describedby={description ? descriptionId : undefined}
      className="fixed inset-0 m-0 flex h-dvh max-h-none w-full max-w-none items-center justify-center bg-transparent p-4 backdrop:bg-black/50 backdrop:backdrop-blur-xs"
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
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) {
          onClose()
        }
      }}
    >
      <div
        className={cn(
          'relative max-h-full w-full max-w-lg overflow-y-auto rounded-lg border bg-card text-card-foreground shadow-lg',
          className,
        )}
      >
        <div className="flex items-start justify-between gap-4 border-b px-6 py-4">
          <div>
            <h2 id={titleId} className="text-lg font-semibold leading-none tracking-tight">
              {title}
            </h2>
            {description && <p id={descriptionId} className="mt-1.5 text-sm text-muted-foreground">{description}</p>}
          </div>
          <Button
            type="button"
            variant="ghost"
            size="icon"
            onClick={onClose}
            aria-label="Close dialog"
            className="h-8 w-8 shrink-0"
          >
            <X className="h-4 w-4" />
          </Button>
        </div>
        <div ref={body} className="p-6">{children}</div>
      </div>
    </dialog>
  )
}
