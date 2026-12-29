import type { components } from '@/api/schema'
import { Button } from '@/components/ui/button'
import { Select } from '@/components/ui/select'
import { Textarea } from '@/components/ui/textarea'
import { Field } from '@/features/licenses/package-approval-ui'

type Profile = components['schemas']['ReviewProfile']
type Revision = components['schemas']['ProjectAiReviewGuidance']
type Catalog = Pick<components['schemas']['ReviewGuidanceState'], 'profiles' | 'components'>
export type ProfileSelection = Pick<components['schemas']['ProposeReviewGuidance'], 'profileId' | 'componentRules'>

export function ProfileText({ profile }: { profile?: Profile | null }) {
  return profile && (
    <div className="space-y-1">
      <p className="text-sm font-medium">{profile.name}</p>
      <p className="text-sm text-muted-foreground">{profile.checklist}</p>
    </div>
  )
}

export function RevisionProfiles({ revision, catalog }: { revision: Revision; catalog: Catalog }) {
  const project = catalog.profiles.find(p => p.id === revision.profileId)
  return <>
    <ProfileText profile={project} />
    {revision.componentRules?.map(rule => (
      <div key={rule.componentId} className="space-y-1 border-l-2 pl-3 text-sm">
        <p className="break-all font-mono text-xs">{rule.path}</p>
        {!catalog.components.some(c => c.id === rule.componentId) &&
          <p className="text-xs text-destructive">Inactive component. This rule cannot currently apply.</p>}
        {rule.profileId
          ? <ProfileText profile={catalog.profiles.find(p => p.id === rule.profileId)} />
          : <p className="text-muted-foreground">Uses the project default{project && ' · ' + project.name}</p>}
        {rule.instructions && <p className="whitespace-pre-wrap break-words">{rule.instructions}</p>}
      </div>
    ))}
  </>
}

function ProfilePicker({ id, label, profiles, value, onChange, fallback }: {
  id: string; label: string; profiles: Profile[]; value?: string | null
  onChange: (value: string | null) => void; fallback: string
}) {
  return (
    <Field id={id} label={label} hint={profiles.find(p => p.id === value)?.checklist}>
      <Select id={id} value={value ?? ''} onChange={event => onChange(event.target.value || null)}>
        <option value="">{fallback}</option>
        {profiles.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}
      </Select>
    </Field>
  )
}

export function ProfileEditor({ catalog, value, onChange }: {
  catalog: Catalog; value: ProfileSelection; onChange: (selection: ProfileSelection) => void
}) {
  const rules = value.componentRules ?? []
  const project = catalog.profiles.find(p => p.id === value.profileId)
  const choices = catalog.components.filter(c => !rules.some(rule => rule.componentId === c.id))
  return (
    <section className="space-y-4 rounded-md border p-4">
      <ProfilePicker id="project-profile" label="Project review profile" profiles={catalog.profiles}
        value={value.profileId} fallback="No additional checklist" onChange={profileId => onChange({ ...value, profileId })} />
      <div className="space-y-1">
        <h4 className="text-sm font-medium">Component overrides</h4>
        <p className="text-xs text-muted-foreground">
          Replace the checklist or add instructions for a component. Project context and custom instructions still apply.
          Files use the nearest active manifest. Unmatched files use the project default.
        </p>
      </div>
      {rules.map(rule => {
        const component = catalog.components.find(c => c.id === rule.componentId)
        const update = (patch: Partial<typeof rule>) => onChange({
          ...value, componentRules: rules.map(r => r === rule ? { ...r, ...patch } : r),
        })
        return (
          <div className="space-y-3 border-t pt-3" key={rule.componentId}>
            <div className="flex items-center justify-between gap-2">
              <span className="break-all font-mono text-xs">{component?.path ?? 'Inactive component · remove this override'}</span>
              <Button type="button" size="sm" variant="outline"
                onClick={() => onChange({ ...value, componentRules: rules.filter(r => r !== rule) })}>Remove override</Button>
            </div>
            <ProfilePicker id={'profile-' + rule.componentId} label="Component review profile" profiles={catalog.profiles}
              value={rule.profileId} fallback={'Use project default' + (project ? ' · ' + project.name : '')}
              onChange={profileId => update({ profileId })} />
            <Field id={'instructions-' + rule.componentId} label="Component instructions" hint="Up to 500 characters. Required when inheriting the project profile.">
              <Textarea id={'instructions-' + rule.componentId} maxLength={500} required={!rule.profileId}
                value={rule.instructions ?? ''} onChange={event => update({ instructions: event.target.value })} />
            </Field>
          </div>
        )
      })}
      {rules.length >= 20 ? <p className="text-xs">Limit of 20 overrides reached.</p> : choices.length > 0 ? (
        <Field id="add-component" label="Add component override">
          <Select id="add-component" value="" onChange={event => {
            const componentId = event.target.value
            if (componentId) onChange({ ...value, componentRules: [...rules, { componentId }] })
          }}>
            <option value="">Choose a manifest…</option>
            {choices.map(c => <option key={c.id} value={c.id}>{c.path}</option>)}
          </Select>
        </Field>
      ) : catalog.components.length === 0 && (
        <p className="text-sm text-muted-foreground">Run a scan with component inventory to add overrides.</p>
      )}
    </section>
  )
}
