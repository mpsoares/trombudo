import assert from 'node:assert/strict'
import { test } from 'node:test'
import { providerName, workItemLink } from './work-items.ts'

const azureBase = 'https://dev.azure.com/acme/Security/_workitems/edit/'

test('equal issue numbers in two repositories are told apart', () => {
  const link = (repository: string) => workItemLink({ id: '7', provider: 'GitHub', url: `https://github.com/acme/${repository}/issues/7`, azureBase })
  assert.deepEqual([link('payments').label, link('security').label], ['acme/payments#7', 'acme/security#7'])
  assert.equal(link('payments').href, 'https://github.com/acme/payments/issues/7')
})

test('an Azure DevOps ticket keeps its link after a switch to GitHub', () => {
  const own = 'https://dev.azure.com/old/P/_workitems/edit/7'
  assert.equal(workItemLink({ id: '7', provider: 'AzureDevOps', url: own, azureBase }).href, own)
  assert.deepEqual(workItemLink({ id: '7', provider: 'AzureDevOps', azureBase }), { label: '#7', href: `${azureBase}7`, provider: 'Azure DevOps' })
  assert.equal(workItemLink({ id: '7', azureBase }).href, `${azureBase}7`)
})

test('an unknown address gives the number only', () => {
  assert.deepEqual(workItemLink({ id: '7' }), { label: '#7', href: null, provider: 'Azure DevOps' })
  // Never an Azure DevOps address for a GitHub issue.
  assert.equal(workItemLink({ id: '7', provider: 'GitHub', azureBase }).href, null)
})

test('only plain https addresses become links', () => {
  for (const url of ['javascript:alert(1)', 'http://dev.azure.com/a', 'https://user:pass@dev.azure.com/a', 'nonsense']) {
    assert.equal(workItemLink({ id: '7', url }).href, null)
  }
  // Only github.com itself is GitHub.
  assert.equal(workItemLink({ id: '7', provider: 'GitHub', url: 'https://github.com.evil.test/acme/payments/issues/7' }).href, null)
})

test('providers have readable names', () => {
  assert.deepEqual(['AzureDevOps', 'GitHub', 'None', undefined].map(providerName), ['Azure DevOps', 'GitHub', 'No provider', 'No provider'])
})
