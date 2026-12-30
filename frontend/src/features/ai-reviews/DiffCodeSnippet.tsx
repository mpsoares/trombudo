import { Fragment, useMemo, useState, type ReactNode } from 'react'
import type { ElementContent } from 'hast'
import { Check, Copy } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'
import { formatLanguageLabel, highlightDiffSnippet } from './diff-snippet'

function renderHast(nodes: ElementContent[], keyPrefix: string): ReactNode[] {
  return nodes.map((node, index) => {
    const key = `${keyPrefix}-${index}`
    if (node.type === 'text') {
      return <Fragment key={key}>{node.value}</Fragment>
    }
    if (node.type === 'element') {
      const className = Array.isArray(node.properties?.className)
        ? node.properties.className.map(String).join(' ')
        : undefined
      return (
        <span key={key} className={className}>
          {renderHast(node.children, key)}
        </span>
      )
    }
    return null
  })
}

export function DiffCodeSnippet({
  snippet,
  filePath,
  startLine,
  endLine,
}: {
  snippet: string
  filePath?: string | null
  startLine?: number | string | null
  endLine?: number | string | null
}) {
  const [copied, setCopied] = useState(false)

  const { language, lines } = useMemo(
    () => highlightDiffSnippet(snippet, filePath, startLine, endLine),
    [snippet, filePath, startLine, endLine],
  )

  const languageLabel = formatLanguageLabel(language)

  const copySnippet = async () => {
    await navigator.clipboard?.writeText(snippet)
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }

  return (
    <div className="overflow-hidden rounded-md border bg-muted/30">
      <div className="flex items-center justify-between gap-2 border-b bg-muted/60 px-3 py-1.5 text-[11px] text-muted-foreground">
        <div className="flex min-w-0 items-center gap-2">
          {languageLabel && (
            <span className="rounded bg-background px-1.5 py-0.5 font-medium text-foreground ring-1 ring-border">
              {languageLabel}
            </span>
          )}
          {filePath && (
            <span className="truncate font-mono" title={filePath}>
              {filePath}
              {startLine != null
                ? `:${startLine}${endLine != null && String(endLine) !== String(startLine) ? `–${endLine}` : ''}`
                : ''}
            </span>
          )}
        </div>
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className="h-6 px-2 text-[11px]"
          aria-label="Copy code snippet"
          onClick={() => void copySnippet()}
        >
          {copied ? (
            <>
              <Check className="h-3 w-3" /> Copied
            </>
          ) : (
            <>
              <Copy className="h-3 w-3" /> Copy
            </>
          )}
        </Button>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full border-collapse font-mono text-xs leading-5">
          <tbody>
            {lines.map((line, idx) => {
              if (line.kind === 'hunk' || line.kind === 'meta') {
                return (
                  <tr key={idx} className="bg-muted/50 text-muted-foreground">
                    <td
                      colSpan={3}
                      className="select-none whitespace-pre px-3 py-0.5 text-[11px]"
                    >
                      {line.code}
                    </td>
                  </tr>
                )
              }

              const rowClass = cn(
                line.kind === 'add' && 'bg-emerald-50/80',
                line.kind === 'del' && 'bg-rose-50/80',
                line.flagged &&
                  (line.kind === 'add'
                    ? 'bg-amber-50/90'
                    : 'bg-amber-50/75'),
              )

              const gutterClass = cn(
                'w-10 select-none border-r border-border/60 px-2 text-right align-top text-[11px] tabular-nums text-muted-foreground',
                line.flagged && 'border-l-2 border-l-amber-500 font-semibold text-amber-900',
              )

              const signClass = cn(
                'w-5 select-none px-1 text-center align-top',
                line.kind === 'add' && 'text-emerald-700',
                line.kind === 'del' && 'text-rose-700',
                line.kind === 'context' && 'text-muted-foreground/60',
              )

              return (
                <tr key={idx} className={rowClass}>
                  <td className={gutterClass}>{line.newLine ?? line.oldLine ?? ''}</td>
                  <td className={signClass}>{line.prefix}</td>
                  <td className="whitespace-pre pr-3 align-top">
                    <code className="hljs">
                      {line.tokens.length > 0 ? renderHast(line.tokens, `l${idx}`) : '\u00A0'}
                    </code>
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </div>
  )
}
