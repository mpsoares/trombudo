import { useEffect, useState, type FormEvent } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import type { components } from '@/api/schema'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { Textarea } from '@/components/ui/textarea'
import { apiClient, extractErrorMessage } from '@/lib/api-client'
import { dateInputValue } from '@/lib/format'

type Campaign = components['schemas']['UpgradeCampaignSummary']

export interface CampaignDraft {
  ecosystem: string
  packageName: string
  targetVersion: string
}

interface CampaignFormDialogProps {
  open: boolean
  onClose: () => void
  /** Present when editing. The package cannot change after the campaign starts. */
  campaign?: Campaign
  /** Prefill for a new campaign, for example from the sprawl list. */
  draft?: CampaignDraft
  onSaved?: (campaign: Campaign) => void
}

export function CampaignFormDialog({ open, onClose, campaign, draft, onSaved }: CampaignFormDialogProps) {
  const queryClient = useQueryClient()
  const [ecosystem, setEcosystem] = useState('nuget')
  const [packageName, setPackageName] = useState('')
  const [targetVersion, setTargetVersion] = useState('')
  const [dueDate, setDueDate] = useState('')
  const [notes, setNotes] = useState('')
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!open) return
    setEcosystem(campaign?.ecosystem ?? draft?.ecosystem ?? 'nuget')
    setPackageName(campaign?.packageName ?? draft?.packageName ?? '')
    setTargetVersion(campaign?.targetVersion ?? draft?.targetVersion ?? '')
    setDueDate(campaign?.dueDate ?? dateInputValue(30))
    setNotes(campaign?.notes ?? '')
    setError(null)
  }, [open, campaign, draft])

  const save = useMutation({
    mutationFn: async () => {
      const common = { targetVersion: targetVersion.trim(), dueDate, notes: notes.trim() || null }
      const { data, error: problem } = campaign
        ? await apiClient.PUT('/api/v1/upgrade-campaigns/{id}', { params: { path: { id: campaign.id } }, body: common })
        : await apiClient.POST('/api/v1/upgrade-campaigns', { body: { ecosystem, packageName: packageName.trim(), ...common } })
      if (!data) throw new Error(extractErrorMessage(problem, 'Could not save the campaign.'))
      return data.campaign
    },
    onSuccess: (saved) => {
      void queryClient.invalidateQueries({ queryKey: ['upgrade-campaigns'] })
      void queryClient.invalidateQueries({ queryKey: ['fragmentation'] })
      onSaved?.(saved)
      onClose()
    },
    onError: (e: Error) => setError(e.message),
  })

  const submit = (event: FormEvent) => {
    event.preventDefault()
    if (save.isPending) return
    setError(null)
    save.mutate()
  }

  return (
    <Dialog
      open={open}
      onClose={() => { if (!save.isPending) onClose() }}
      title={campaign ? 'Edit upgrade campaign' : 'Start upgrade campaign'}
      description="Progress is calculated from the latest inventory. A project is done when every version it uses meets the target."
    >
      <form className="space-y-4" onSubmit={submit}>
        <div className="grid gap-3 sm:grid-cols-[8rem_1fr]">
          <label className="space-y-1 text-sm font-medium">
            Ecosystem
            <Select value={ecosystem} disabled={!!campaign || save.isPending} onChange={(e) => setEcosystem(e.target.value)}>
              <option value="nuget">nuget</option>
              <option value="npm">npm</option>
            </Select>
          </label>
          <label className="space-y-1 text-sm font-medium">
            Package
            <Input required maxLength={300} value={packageName} disabled={!!campaign || save.isPending} className="font-mono"
              placeholder="Newtonsoft.Json" onChange={(e) => setPackageName(e.target.value)} />
          </label>
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="space-y-1 text-sm font-medium">
            Target version
            <Input required disabled={save.isPending} maxLength={100} value={targetVersion} className="font-mono" placeholder="13.0.3"
              onChange={(e) => setTargetVersion(e.target.value)} />
            <span className="block text-xs font-normal text-muted-foreground">Projects on this version or newer are done.</span>
          </label>
          <label className="space-y-1 text-sm font-medium">
            Due date
            <Input required disabled={save.isPending} type="date" value={dueDate} onChange={(e) => setDueDate(e.target.value)} />
          </label>
        </div>
        <label className="block space-y-1 text-sm font-medium">
          Notes <span className="font-normal text-muted-foreground">(optional)</span>
          <Textarea disabled={save.isPending} maxLength={1000} rows={3} value={notes} onChange={(e) => setNotes(e.target.value)}
            placeholder="Why this upgrade, and anything teams should know" />
        </label>
        {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" disabled={save.isPending} onClick={onClose}>Cancel</Button>
          <Button type="submit" disabled={save.isPending || !targetVersion.trim() || !packageName.trim() || !dueDate}>
            {save.isPending ? 'Saving…' : campaign ? 'Save changes' : 'Start campaign'}
          </Button>
        </div>
      </form>
    </Dialog>
  )
}
