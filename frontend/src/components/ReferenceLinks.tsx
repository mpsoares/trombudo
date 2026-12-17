import { ExternalLink } from 'lucide-react'
import { referenceLinks } from '@/lib/reference-links'

export function ReferenceLinks({ id, license = false }: { id: string; license?: boolean }) {
  const links = referenceLinks(id, license)
  if (!links.length) return <>{id}</>

  return (
    <span className="inline-flex flex-wrap items-baseline gap-x-2 gap-y-1">
      {links.map(({ source, url }, index) => (
        <a
          key={source}
          href={url}
          target="_blank"
          rel="noopener noreferrer"
          title={`Open ${id} on ${source} in a new tab`}
          aria-label={`${id} on ${source} (opens in a new tab)`}
          className="inline-flex items-center gap-1 rounded-sm text-primary underline decoration-primary/40 underline-offset-2 hover:decoration-current focus-visible:outline-2 focus-visible:outline-offset-2"
        >
          {index === 0 ? id : source}
          <ExternalLink aria-hidden="true" className="size-3 shrink-0" />
        </a>
      ))}
    </span>
  )
}
