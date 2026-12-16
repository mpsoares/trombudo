import { execFileSync } from 'node:child_process'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const frontendRoot = path.resolve(__dirname, '..')
const outputDir = path.join(frontendRoot, 'src', 'api')
const outputFile = path.join(outputDir, 'schema.d.ts')

const openApiSource = process.env.OPENAPI_URL ?? 'http://localhost:5080/openapi/v1.json'

mkdirSync(outputDir, { recursive: true })

const binName = process.platform === 'win32' ? 'openapi-typescript.cmd' : 'openapi-typescript'
const binPath = path.join(frontendRoot, 'node_modules', '.bin', binName)

console.log(`Generating OpenAPI TypeScript types from ${openApiSource}...`)
execFileSync(binPath, [openApiSource, '-o', outputFile], {
  cwd: frontendRoot,
  stdio: 'inherit',
  shell: process.platform === 'win32',
})

const generated = readFileSync(outputFile, 'utf8')
const banner = '// AUTO-GENERATED FILE — DO NOT EDIT MANUALLY. Run `npm run gen:api` to regenerate.\n'
if (!generated.startsWith('// AUTO-GENERATED')) {
  writeFileSync(outputFile, `${banner}${generated}`, 'utf8')
}

console.log(`Generated ${path.relative(frontendRoot, outputFile)}`)
