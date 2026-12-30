import type { components } from '../../api/schema'

type Status = components['schemas']['UpgradeCampaignStatus']

export function supportsCampaign(ecosystem: string) {
  const name = ecosystem.trim().toLowerCase()
  return name === 'nuget' || name === 'npm'
}

export function campaignStatusAfterSave(filter: Status | '', saved: Status): Status | '' {
  return filter === '' ? '' : saved
}
