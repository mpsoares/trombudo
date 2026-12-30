import assert from 'node:assert/strict'
import { test } from 'node:test'
import { campaignStatusAfterSave, supportsCampaign } from './campaign-options.ts'

test('campaigns are available only for npm and NuGet packages', () => {
  for (const name of ['npm', 'NPM', 'NuGet', 'nuget']) assert.equal(supportsCampaign(name), true)
  for (const name of ['pypi', 'maven', '']) assert.equal(supportsCampaign(name), false)
})

test('saving keeps the campaign visible and preserves an unfiltered list', () => {
  assert.equal(campaignStatusAfterSave('Closed', 'Active'), 'Active')
  assert.equal(campaignStatusAfterSave('Active', 'Active'), 'Active')
  assert.equal(campaignStatusAfterSave('', 'Active'), '')
})
