import assert from 'node:assert/strict'
import test from 'node:test'
import { parseRoute } from './routes.ts'

test('a project address is decoded', () => {
  assert.deepEqual(parseRoute('/projects/a%20b'), { page: 'project-detail', projectId: 'a b', reviewId: undefined })
})

// The router reads the address while it renders, so an error here would leave the page empty.
test('an address that cannot be decoded is not found', () => {
  for (const path of ['/projects/%', '/projects/%E0%A4', '/projects/50%off/ai-reviews/1']) {
    assert.deepEqual(parseRoute(path), { page: 'not-found' })
  }
})

test('personal access token route resolves cleanly', () => {
  assert.deepEqual(parseRoute('/account/tokens'), { page: 'personal-tokens' })
  assert.deepEqual(parseRoute('/account/tokens/'), { page: 'personal-tokens' })
})

test('about route resolves cleanly', () => {
  assert.deepEqual(parseRoute('/about'), { page: 'about' })
  assert.deepEqual(parseRoute('/about/'), { page: 'about' })
})
