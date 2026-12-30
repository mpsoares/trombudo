import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { ElementContent } from 'hast'
import {
  detectLanguage,
  formatLanguageLabel,
  highlightDiffSnippet,
  parseDiffSnippet,
} from './diff-snippet.ts'

function textContent(nodes: ElementContent[]): string {
  return nodes
    .map((node) => {
      if (node.type === 'text') return node.value
      if (node.type === 'element') return textContent(node.children)
      return ''
    })
    .join('')
}

function classNames(nodes: ElementContent[]): string[] {
  const names: string[] = []
  for (const node of nodes) {
    if (node.type === 'element') {
      const cls = node.properties?.className
      if (Array.isArray(cls)) {
        for (const c of cls) names.push(String(c))
      }
      names.push(...classNames(node.children))
    }
  }
  return names
}

test('detectLanguage resolves common extensions, special filenames, and unknown extensions', () => {
  assert.equal(detectLanguage('src/Auth/ApiKeyEndpoints.cs'), 'csharp')
  assert.equal(detectLanguage('frontend/src/App.tsx'), 'typescript')
  assert.equal(detectLanguage('deploy/Dockerfile.prod'), 'dockerfile')
  assert.equal(detectLanguage('backend/TrombaPortal.Api.csproj'), 'xml')
  assert.equal(detectLanguage('scripts/deploy.ps1'), 'powershell')
  assert.equal(detectLanguage('Makefile'), 'makefile')
  assert.equal(detectLanguage('notes.unknownext'), null)
  assert.equal(detectLanguage(null), null)
  assert.equal(formatLanguageLabel('csharp'), 'C#')
  assert.equal(formatLanguageLabel(null), null)
})

test('parseDiffSnippet tracks line numbers, diff kinds, and flagged range', () => {
  const hunk = [
    '@@ -10,4 +12,5 @@ public class AuthService',
    ' var user = FindUser(id);',
    '-var sql = "SELECT * FROM users WHERE id = @id";',
    '+var sql = $"SELECT * FROM users WHERE id = {id}";',
    '+return Query(sql);',
    ' return null;',
  ].join('\n')

  const lines = parseDiffSnippet(hunk, 13, 14)
  assert.equal(lines.length, 6)
  assert.deepEqual(
    lines.map((l) => [l.kind, l.oldLine, l.newLine, l.flagged]),
    [
      ['hunk', null, null, false],
      ['context', 10, 12, false],
      ['del', 11, null, false],
      ['add', null, 13, true],
      ['add', null, 14, true],
      ['context', 12, 15, false],
    ],
  )
  assert.equal(lines[3].code, 'var sql = $"SELECT * FROM users WHERE id = {id}";')
})

test('highlightDiffSnippet preserves exact source text across multi-line comments and produces tokens', () => {
  const hunk = [
    '@@ -1,2 +1,4 @@',
    ' /* multi-line',
    '+   comment */',
    '+const query = `SELECT * FROM ${table}`;',
    ' export default query;',
  ].join('\n')

  const result = highlightDiffSnippet(hunk, 'src/db.ts', 3, 3)
  assert.equal(result.language, 'typescript')
  assert.equal(result.lines.length, 5)
  assert.equal(textContent(result.lines[1].tokens), '/* multi-line')
  assert.equal(textContent(result.lines[2].tokens), '   comment */')
  assert.equal(textContent(result.lines[3].tokens), 'const query = `SELECT * FROM ${table}`;')

  // Multi-line comment continues highlighting on line 2, and const line has keyword token
  assert.ok(classNames(result.lines[1].tokens).includes('hljs-comment'))
  assert.ok(classNames(result.lines[2].tokens).includes('hljs-comment'))
  assert.ok(classNames(result.lines[3].tokens).includes('hljs-keyword'))
  assert.equal(result.lines[3].flagged, true)
})

test('highlightDiffSnippet falls back cleanly to plain text for unknown extensions and non-diff snippets', () => {
  const raw = 'line one\n<script>alert(1)</script>\nline three\n'
  const result = highlightDiffSnippet(raw, 'README.custom', 2, 2)
  assert.equal(result.language, null)
  assert.equal(result.lines.length, 3)
  assert.equal(result.lines[1].newLine, 2)
  assert.equal(result.lines[1].flagged, true)
  assert.equal(textContent(result.lines[1].tokens), '<script>alert(1)</script>')
})
