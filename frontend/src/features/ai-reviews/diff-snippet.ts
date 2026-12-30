import type { ElementContent, Root } from 'hast'
import dockerfile from 'highlight.js/lib/languages/dockerfile'
import powershell from 'highlight.js/lib/languages/powershell'
import { common, createLowlight } from 'lowlight'

const lowlight = createLowlight({
  ...common,
  dockerfile,
  powershell,
})

export type DiffLineKind = 'hunk' | 'meta' | 'add' | 'del' | 'context'

export interface ParsedDiffLine {
  kind: DiffLineKind
  oldLine: number | null
  newLine: number | null
  prefix: string
  code: string
  flagged: boolean
}

export interface HighlightedDiffLine extends ParsedDiffLine {
  tokens: ElementContent[]
}

const EXTENSION_LANGUAGES: Record<string, string> = {
  cs: 'csharp',
  csx: 'csharp',
  ts: 'typescript',
  tsx: 'typescript',
  mts: 'typescript',
  cts: 'typescript',
  js: 'javascript',
  jsx: 'javascript',
  mjs: 'javascript',
  cjs: 'javascript',
  py: 'python',
  pyw: 'python',
  go: 'go',
  java: 'java',
  kt: 'kotlin',
  kts: 'kotlin',
  rs: 'rust',
  rb: 'ruby',
  php: 'php',
  c: 'c',
  h: 'c',
  cpp: 'cpp',
  cc: 'cpp',
  cxx: 'cpp',
  hpp: 'cpp',
  hh: 'cpp',
  hxx: 'cpp',
  swift: 'swift',
  vb: 'vbnet',
  sql: 'sql',
  json: 'json',
  jsonc: 'json',
  yml: 'yaml',
  yaml: 'yaml',
  xml: 'xml',
  csproj: 'xml',
  vbproj: 'xml',
  fsproj: 'xml',
  props: 'xml',
  targets: 'xml',
  config: 'xml',
  xaml: 'xml',
  html: 'xml',
  htm: 'xml',
  svg: 'xml',
  cshtml: 'xml',
  css: 'css',
  scss: 'scss',
  less: 'less',
  sh: 'bash',
  bash: 'bash',
  zsh: 'bash',
  ps1: 'powershell',
  psm1: 'powershell',
  psd1: 'powershell',
  dockerfile: 'dockerfile',
  md: 'markdown',
  mdx: 'markdown',
  toml: 'ini',
  ini: 'ini',
  cfg: 'ini',
  conf: 'ini',
  graphql: 'graphql',
  gql: 'graphql',
  lua: 'lua',
  pl: 'perl',
  pm: 'perl',
  r: 'r',
}

const LANGUAGE_LABELS: Record<string, string> = {
  csharp: 'C#',
  typescript: 'TypeScript',
  javascript: 'JavaScript',
  python: 'Python',
  go: 'Go',
  java: 'Java',
  kotlin: 'Kotlin',
  rust: 'Rust',
  ruby: 'Ruby',
  php: 'PHP',
  c: 'C',
  cpp: 'C++',
  swift: 'Swift',
  vbnet: 'VB.NET',
  sql: 'SQL',
  json: 'JSON',
  yaml: 'YAML',
  xml: 'XML',
  css: 'CSS',
  scss: 'SCSS',
  less: 'Less',
  bash: 'Bash',
  powershell: 'PowerShell',
  dockerfile: 'Dockerfile',
  markdown: 'Markdown',
  ini: 'INI',
  graphql: 'GraphQL',
  lua: 'Lua',
  perl: 'Perl',
  r: 'R',
  makefile: 'Makefile',
}

const HUNK_HEADER_RE = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/

export function detectLanguage(filePath?: string | null): string | null {
  if (!filePath) return null
  const normalized = filePath.replace(/\\/g, '/').trim()
  const base = (normalized.split('/').pop() ?? '').toLowerCase()
  if (!base) return null

  if (base === 'dockerfile' || base.startsWith('dockerfile.')) return 'dockerfile'
  if (base === 'makefile' || base === 'gnumakefile' || base === 'cmakelists.txt') return 'makefile'
  if (base === '.env' || base.startsWith('.env.')) return 'ini'

  const dot = base.lastIndexOf('.')
  if (dot <= 0 || dot === base.length - 1) return null
  const ext = base.slice(dot + 1)
  return EXTENSION_LANGUAGES[ext] ?? null
}

export function formatLanguageLabel(language: string | null): string | null {
  if (!language) return null
  return LANGUAGE_LABELS[language] ?? language
}

function parseLineNumber(value?: number | string | null): number | null {
  if (value == null || value === '') return null
  const parsed = typeof value === 'number' ? value : Number(value)
  return Number.isFinite(parsed) && parsed > 0 ? Math.trunc(parsed) : null
}

export function parseDiffSnippet(
  snippet: string,
  startLine?: number | string | null,
  endLine?: number | string | null,
): ParsedDiffLine[] {
  const normalized = snippet.replace(/\r\n/g, '\n')
  const rawLines = normalized.split('\n')
  if (rawLines.length > 1 && rawLines[rawLines.length - 1] === '') {
    rawLines.pop()
  }

  const start = parseLineNumber(startLine)
  const end = parseLineNumber(endLine) ?? start
  const isFlagged = (lineNum: number | null) =>
    lineNum !== null && start !== null && end !== null && lineNum >= start && lineNum <= end

  const hasDiffHeaders = rawLines.some((line) => HUNK_HEADER_RE.test(line))
  if (!hasDiffHeaders) {
    return rawLines.map((line, idx) => {
      const lineNumber = idx + 1
      return {
        kind: 'context',
        oldLine: null,
        newLine: lineNumber,
        prefix: '',
        code: line,
        flagged: isFlagged(lineNumber),
      }
    })
  }

  const result: ParsedDiffLine[] = []
  let oldLine = 1
  let newLine = 1
  let inHunk = false

  for (const line of rawLines) {
    const hunkMatch = HUNK_HEADER_RE.exec(line)
    if (hunkMatch) {
      oldLine = Number(hunkMatch[1])
      newLine = Number(hunkMatch[2])
      inHunk = true
      result.push({
        kind: 'hunk',
        oldLine: null,
        newLine: null,
        prefix: '',
        code: line,
        flagged: false,
      })
      continue
    }

    if (
      line.startsWith('\\ No newline') ||
      (!inHunk && (line.startsWith('diff --git ') || line.startsWith('index ') || line.startsWith('--- ') || line.startsWith('+++ ')))
    ) {
      result.push({
        kind: 'meta',
        oldLine: null,
        newLine: null,
        prefix: '',
        code: line,
        flagged: false,
      })
      continue
    }

    if (line.startsWith('+')) {
      const currentNew = newLine++
      result.push({
        kind: 'add',
        oldLine: null,
        newLine: currentNew,
        prefix: '+',
        code: line.slice(1),
        flagged: isFlagged(currentNew),
      })
      continue
    }

    if (line.startsWith('-')) {
      const currentOld = oldLine++
      result.push({
        kind: 'del',
        oldLine: currentOld,
        newLine: null,
        prefix: '-',
        code: line.slice(1),
        flagged: false,
      })
      continue
    }

    const currentOld = oldLine++
    const currentNew = newLine++
    const hasSpacePrefix = line.startsWith(' ')
    result.push({
      kind: 'context',
      oldLine: currentOld,
      newLine: currentNew,
      prefix: hasSpacePrefix ? ' ' : '',
      code: hasSpacePrefix ? line.slice(1) : line,
      flagged: isFlagged(currentNew),
    })
  }

  return result
}

function splitNodeByNewline(node: ElementContent): ElementContent[][] {
  if (node.type === 'text') {
    const parts = node.value.split('\n')
    return parts.map((part) => (part.length > 0 ? [{ type: 'text', value: part }] : []))
  }

  if (node.type !== 'element') {
    return [[node]]
  }

  const lines: ElementContent[][] = [[]]
  for (const child of node.children) {
    const childLines = splitNodeByNewline(child)
    for (let i = 0; i < childLines.length; i++) {
      if (i > 0) lines.push([])
      if (childLines[i].length > 0) {
        lines[lines.length - 1].push({
          ...node,
          children: childLines[i],
        })
      }
    }
  }
  return lines
}

export function splitHastByNewline(root: Root): ElementContent[][] {
  const lines: ElementContent[][] = [[]]
  for (const child of root.children) {
    const childLines = splitNodeByNewline(child as ElementContent)
    for (let i = 0; i < childLines.length; i++) {
      if (i > 0) lines.push([])
      lines[lines.length - 1].push(...childLines[i])
    }
  }
  return lines
}

function highlightBlock(codes: string[], language: string | null): ElementContent[][] {
  if (!language || codes.length === 0) {
    return codes.map((code) => (code.length > 0 ? [{ type: 'text', value: code }] : []))
  }

  try {
    const tree = lowlight.highlight(language, codes.join('\n'))
    const split = splitHastByNewline(tree)
    return codes.map((code, idx) => split[idx] ?? (code.length > 0 ? [{ type: 'text', value: code }] : []))
  } catch {
    return codes.map((code) => (code.length > 0 ? [{ type: 'text', value: code }] : []))
  }
}

export function highlightDiffSnippet(
  snippet: string,
  filePath?: string | null,
  startLine?: number | string | null,
  endLine?: number | string | null,
): { language: string | null; lines: HighlightedDiffLine[] } {
  const language = detectLanguage(filePath)
  const parsed = parseDiffSnippet(snippet, startLine, endLine)

  // Highlight new-file lines (context + add) together so multi-line strings/comments stay intact.
  const newIndices: number[] = []
  const newCodes: string[] = []
  const delIndices: number[] = []
  const delCodes: string[] = []

  parsed.forEach((line, idx) => {
    if (line.kind === 'add' || line.kind === 'context') {
      newIndices.push(idx)
      newCodes.push(line.code)
    } else if (line.kind === 'del') {
      delIndices.push(idx)
      delCodes.push(line.code)
    }
  })

  const tokensByLine: ElementContent[][] = parsed.map((line) =>
    line.code.length > 0 ? [{ type: 'text', value: line.code }] : [],
  )

  const highlightedNew = highlightBlock(newCodes, language)
  newIndices.forEach((lineIdx, i) => {
    tokensByLine[lineIdx] = highlightedNew[i]
  })

  const highlightedDel = highlightBlock(delCodes, language)
  delIndices.forEach((lineIdx, i) => {
    tokensByLine[lineIdx] = highlightedDel[i]
  })

  return {
    language,
    lines: parsed.map((line, idx) => ({
      ...line,
      tokens: tokensByLine[idx],
    })),
  }
}
