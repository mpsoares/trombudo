import type { ReactNode } from 'react'
import ReactMarkdown, { type Components } from 'react-markdown'
import remarkGfm from 'remark-gfm'

const heading = ({ children }: { children?: ReactNode }) => <h4 className="pt-1 font-semibold">{children}</h4>

const components: Components = {
  // Advisory headings sit below the drawer's own h3.
  h1: heading, h2: heading, h3: heading, h4: heading, h5: heading, h6: heading,
  a: ({ href, children }) =>
    /^https?:\/\//i.test(href ?? '') ? (
      <a className="text-primary underline underline-offset-2" href={href} target="_blank" rel="noopener noreferrer nofollow">
        {children}
      </a>
    ) : (
      <>{children}</>
    ),
  // Never load a remote image: it would tell a third party who reads which advisory.
  img: ({ alt }) => <>{alt ? `[image: ${alt}]` : null}</>,
  ul: ({ children }) => <ul className="list-disc space-y-1 pl-5">{children}</ul>,
  ol: ({ children }) => <ol className="list-decimal space-y-1 pl-5">{children}</ol>,
  table: ({ children }) => (
    <div className="overflow-x-auto">
      <table className="w-full border-collapse text-xs">{children}</table>
    </div>
  ),
  th: ({ children }) => <th className="border bg-muted/40 px-2 py-1 text-left font-semibold">{children}</th>,
  td: ({ children }) => <td className="border px-2 py-1 align-top">{children}</td>,
  blockquote: ({ children }) => <blockquote className="border-l-2 pl-3 text-muted-foreground">{children}</blockquote>,
  pre: ({ children }) => (
    <pre className="overflow-x-auto whitespace-pre rounded-md border bg-muted/40 p-3 text-xs [&_code]:bg-transparent [&_code]:p-0">
      {children}
    </pre>
  ),
  code: ({ children }) => <code className="rounded bg-muted px-1 font-mono text-xs">{children}</code>,
}

/** Renders untrusted Markdown. Raw HTML in the source is shown as text, never as markup. */
export function Markdown({ children }: { children: string }) {
  return (
    <div className="space-y-2 leading-relaxed">
      <ReactMarkdown remarkPlugins={[remarkGfm]} components={components}>{children}</ReactMarkdown>
    </div>
  )
}
