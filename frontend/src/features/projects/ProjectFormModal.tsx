import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { FileUp } from 'lucide-react'
import type { components } from '@/api/schema'
import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { SbomImportResultSummary } from '@/features/projects/SbomImportModal'
import { uploadProjectSbom, type SbomImportResponse } from '@/features/projects/sbom-import-api'
import { apiClient, extractErrorMessage } from '@/lib/api-client'

type ProjectDetailResponse = components['schemas']['ProjectDetailResponse']
type ProjectCriticalityTier = components['schemas']['ProjectCriticalityTier']
type ProjectOrigin = components['schemas']['ProjectOrigin']

interface ProjectFormModalProps {
  open: boolean
  editing: ProjectDetailResponse | null
  onClose: () => void
  onSaved?: (project: ProjectDetailResponse) => void
}

export function ProjectFormModal({ open, editing, onClose, onSaved }: ProjectFormModalProps) {
  const queryClient = useQueryClient()

  const [slug, setSlug] = useState('')
  const [name, setName] = useState('')
  const [defaultBranch, setDefaultBranch] = useState('main')
  const [repositoryUrl, setRepositoryUrl] = useState('')
  const [groupId, setGroupId] = useState('')
  const [ownerTeam, setOwnerTeam] = useState('')
  const [ownerEmail, setOwnerEmail] = useState('')
  const [tier, setTier] = useState<ProjectCriticalityTier>('Tier2')
  const [tagsInput, setTagsInput] = useState('')
  const [origin, setOrigin] = useState<ProjectOrigin>('FirstParty')
  const [vendorName, setVendorName] = useState('')
  const [vendorContactEmail, setVendorContactEmail] = useState('')
  const [vendorProductVersion, setVendorProductVersion] = useState('')
  const [initialSbomFile, setInitialSbomFile] = useState<File | null>(null)
  const [createdProject, setCreatedProject] = useState<ProjectDetailResponse | null>(null)
  const [importResult, setImportResult] = useState<SbomImportResponse | null>(null)
  const [importErrorMsg, setImportErrorMsg] = useState<string | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  useEffect(() => {
    if (!open) return
    setErrorMsg(null)
    setInitialSbomFile(null)
    setCreatedProject(null)
    setImportResult(null)
    setImportErrorMsg(null)
    if (editing) {
      setSlug(editing.slug)
      setName(editing.name)
      setDefaultBranch(editing.defaultBranch)
      setRepositoryUrl(editing.repositoryUrl ?? '')
      setGroupId(editing.groupId ?? '')
      setOwnerTeam(editing.ownerTeam ?? '')
      setOwnerEmail(editing.ownerEmail ?? '')
      setTier(editing.criticalityTier)
      setTagsInput(editing.tags.join(', '))
      setOrigin(editing.origin ?? 'FirstParty')
      setVendorName(editing.vendorName ?? '')
      setVendorContactEmail(editing.vendorContactEmail ?? '')
      setVendorProductVersion(editing.vendorProductVersion ?? '')
    } else {
      setSlug('')
      setName('')
      setDefaultBranch('main')
      setRepositoryUrl('')
      setGroupId('')
      setOwnerTeam('')
      setOwnerEmail('')
      setTier('Tier2')
      setTagsInput('')
      setOrigin('FirstParty')
      setVendorName('')
      setVendorContactEmail('')
      setVendorProductVersion('')
    }
  }, [editing, open])

  const groupsQuery = useQuery({
    queryKey: ['project-groups'],
    enabled: open,
    queryFn: async () => {
      const { data, error } = await apiClient.GET('/api/v1/project-groups')
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to load project groups'))
      }
      return data
    },
  })

  const saveMutation = useMutation({
    mutationFn: async () => {
      const tags = tagsInput
        .split(',')
        .map((t) => t.trim())
        .filter(Boolean)

      if (editing) {
        const { data, error } = await apiClient.PUT('/api/v1/projects/{id}', {
          params: { path: { id: editing.id } },
          body: {
            name: name.trim(),
            defaultBranch: defaultBranch.trim() || 'main',
            repositoryUrl: repositoryUrl.trim() || null,
            groupId: groupId || null,
            ownerTeam: ownerTeam.trim() || null,
            ownerEmail: ownerEmail.trim() || null,
            criticalityTier: tier,
            tags,
            origin,
            vendorName: origin === 'ThirdParty' ? vendorName.trim() || null : null,
            vendorContactEmail: origin === 'ThirdParty' ? vendorContactEmail.trim() || null : null,
            vendorProductVersion: origin === 'ThirdParty' ? vendorProductVersion.trim() || null : null,
          },
        })
        if (error || !data) {
          throw new Error(extractErrorMessage(error, 'Failed to update project'))
        }
        return data
      }

      const { data, error } = await apiClient.POST('/api/v1/projects', {
        body: {
          slug: slug.trim().toLowerCase(),
          name: name.trim(),
          defaultBranch: defaultBranch.trim() || 'main',
          repositoryUrl: repositoryUrl.trim() || null,
          groupId: groupId || null,
          ownerTeam: ownerTeam.trim() || null,
          ownerEmail: ownerEmail.trim() || null,
          criticalityTier: tier,
          tags,
          origin,
          vendorName: origin === 'ThirdParty' ? vendorName.trim() || null : null,
          vendorContactEmail: origin === 'ThirdParty' ? vendorContactEmail.trim() || null : null,
          vendorProductVersion: origin === 'ThirdParty' ? vendorProductVersion.trim() || null : null,
        },
      })
      if (error || !data) {
        throw new Error(extractErrorMessage(error, 'Failed to create project'))
      }
      return data
    },
    onSuccess: (saved) => {
      void queryClient.invalidateQueries({ queryKey: ['projects'] })
      void queryClient.invalidateQueries({ queryKey: ['project-groups'] })
      void queryClient.invalidateQueries({ queryKey: ['admin', 'projects', 'overview'] })
      if (!editing && initialSbomFile) {
        setCreatedProject(saved)
        setImportErrorMsg(null)
        importMutation.mutate({ project: saved, file: initialSbomFile })
        return
      }
      onSaved?.(saved)
      onClose()
    },
    onError: (err) => {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to save project')
    },
  })

  const importMutation = useMutation({
    mutationFn: async ({ project, file }: { project: ProjectDetailResponse; file: File }) =>
      uploadProjectSbom(project.id, { file, branch: project.defaultBranch }),
    onSuccess: (res) => {
      setImportResult(res)
      setImportErrorMsg(null)
      void queryClient.invalidateQueries({ queryKey: ['projects'] })
      void queryClient.invalidateQueries({ queryKey: ['projects', res.projectId] })
    },
    onError: (err) => {
      setImportErrorMsg(err instanceof Error ? err.message : 'Initial SBOM import failed')
    },
  })

  const finishAfterCreate = () => {
    const created = createdProject
    onClose()
    if (created) {
      onSaved?.(created)
    }
  }

  const dialogTitle = importResult
    ? `Project Created · ${createdProject?.name ?? ''}`
    : createdProject
      ? `Initial SBOM Import · ${createdProject.name}`
      : editing
        ? `Edit Project · ${editing.slug}`
        : 'Create Project'

  return (
    <Dialog
      open={open}
      onClose={createdProject ? finishAfterCreate : onClose}
      title={dialogTitle}
      description={
        createdProject
          ? `Project '${createdProject.slug}' has been created.`
          : 'Configure ownership, criticality tier, product grouping, and tags.'
      }
      className="max-w-xl"
    >
      {importResult ? (
        <SbomImportResultSummary result={importResult} onDone={finishAfterCreate} />
      ) : createdProject ? (
        <div className="space-y-4">
          {importMutation.isPending ? (
            <p className="py-6 text-center text-sm text-muted-foreground">
              Importing initial SBOM into <span className="font-mono">{createdProject.defaultBranch}</span>…
            </p>
          ) : (
            <>
              <div className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
                <p className="font-semibold">
                  Project <span className="font-mono">{createdProject.slug}</span> was created, but
                  the initial SBOM import failed:
                </p>
                <p className="mt-1">{importErrorMsg}</p>
              </div>
              <div className="space-y-1.5">
                <label htmlFor="retry-sbom-file" className="text-sm font-medium">
                  SBOM File (CycloneDX 1.4–1.6 or SPDX 2.2, 2.3 or 3.0 JSON)
                </label>
                <Input
                  id="retry-sbom-file"
                  type="file"
                  accept=".json,application/json"
                  onChange={(e) => setInitialSbomFile(e.target.files?.[0] ?? null)}
                />
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <Button type="button" variant="outline" onClick={finishAfterCreate}>
                  Skip
                </Button>
                <Button
                  type="button"
                  disabled={!initialSbomFile || importMutation.isPending}
                  onClick={() => {
                    if (!initialSbomFile) return
                    setImportErrorMsg(null)
                    importMutation.mutate({ project: createdProject, file: initialSbomFile })
                  }}
                >
                  <FileUp className="mr-1.5 h-4 w-4" />
                  Retry import
                </Button>
              </div>
            </>
          )}
        </div>
      ) : (
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault()
          if (!editing && !slug.trim()) {
            setErrorMsg('Project slug is required.')
            return
          }
          if (!name.trim()) {
            setErrorMsg('Project name is required.')
            return
          }
          setErrorMsg(null)
          saveMutation.mutate()
        }}
      >
        <div className="grid gap-3 sm:grid-cols-2">
          {!editing && (
            <div className="space-y-1.5">
              <label htmlFor="proj-slug" className="text-sm font-medium">
                Slug *
              </label>
              <Input
                id="proj-slug"
                required
                value={slug}
                onChange={(e) => setSlug(e.target.value)}
                placeholder="billing-api"
              />
            </div>
          )}

          <div className={editing ? 'space-y-1.5 sm:col-span-2' : 'space-y-1.5'}>
            <label htmlFor="proj-name" className="text-sm font-medium">
              Display Name *
            </label>
            <Input
              id="proj-name"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Billing API"
            />
          </div>
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          <div className="space-y-1.5">
            <label htmlFor="proj-branch" className="text-sm font-medium">
              Default Branch *
            </label>
            <Input
              id="proj-branch"
              required
              value={defaultBranch}
              onChange={(e) => setDefaultBranch(e.target.value)}
              placeholder="main"
            />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="proj-tier" className="text-sm font-medium">
              Criticality Tier
            </label>
            <Select
              id="proj-tier"
              value={tier}
              onChange={(e) => setTier(e.target.value as ProjectCriticalityTier)}
            >
              <option value="Tier1">Tier 1 · Mission Critical</option>
              <option value="Tier2">Tier 2 · Production</option>
              <option value="Tier3">Tier 3 · Internal</option>
              <option value="Experimental">Experimental</option>
            </Select>
          </div>
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          <div className="space-y-1.5">
            <label htmlFor="proj-origin" className="text-sm font-medium">
              Origin
            </label>
            <Select id="proj-origin" value={origin} onChange={(e) => setOrigin(e.target.value as ProjectOrigin)}>
              <option value="FirstParty">First party · we make it</option>
              <option value="ThirdParty">Third party · a vendor makes it</option>
            </Select>
          </div>
          {origin === 'ThirdParty' && (
            <>
              <div className="space-y-1.5">
                <label htmlFor="proj-vendor" className="text-sm font-medium">
                  Vendor Name
                </label>
                <Input id="proj-vendor" maxLength={200} value={vendorName} onChange={(e) => setVendorName(e.target.value)} placeholder="Acme Corp" />
              </div>
              <div className="space-y-1.5">
                <label htmlFor="proj-vendor-email" className="text-sm font-medium">
                  Vendor Contact Email
                </label>
                <Input
                  id="proj-vendor-email"
                  type="email"
                  maxLength={256}
                  value={vendorContactEmail}
                  onChange={(e) => setVendorContactEmail(e.target.value)}
                  placeholder="security@vendor.com"
                />
              </div>
              <div className="space-y-1.5">
                <label htmlFor="proj-vendor-version" className="text-sm font-medium">
                  Product Version
                </label>
                <Input
                  id="proj-vendor-version"
                  maxLength={128}
                  value={vendorProductVersion}
                  onChange={(e) => setVendorProductVersion(e.target.value)}
                  placeholder="Updated when the vendor sends an SBOM"
                />
              </div>
            </>
          )}
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          <div className="space-y-1.5">
            <label htmlFor="proj-group" className="text-sm font-medium">
              Product Group
            </label>
            <Select
              id="proj-group"
              value={groupId}
              onChange={(e) => setGroupId(e.target.value)}
            >
              <option value="">Ungrouped</option>
              {(groupsQuery.data ?? []).map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
            </Select>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="proj-repo" className="text-sm font-medium">
              Repository URL
            </label>
            <Input
              id="proj-repo"
              type="url"
              value={repositoryUrl}
              onChange={(e) => setRepositoryUrl(e.target.value)}
              placeholder="https://dev.azure.com/org/proj/_git/repo"
            />
          </div>
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          <div className="space-y-1.5">
            <label htmlFor="proj-team" className="text-sm font-medium">
              Owner Team
            </label>
            <Input
              id="proj-team"
              value={ownerTeam}
              onChange={(e) => setOwnerTeam(e.target.value)}
              placeholder="Platform Security"
            />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="proj-email" className="text-sm font-medium">
              Owner Email
            </label>
            <Input
              id="proj-email"
              type="email"
              value={ownerEmail}
              onChange={(e) => setOwnerEmail(e.target.value)}
              placeholder="team@company.com"
            />
          </div>
        </div>

        <div className="space-y-1.5">
          <label htmlFor="proj-tags" className="text-sm font-medium">
            Tags (comma-separated)
          </label>
          <Input
            id="proj-tags"
            value={tagsInput}
            onChange={(e) => setTagsInput(e.target.value)}
            placeholder="customer-facing, pci, dotnet"
          />
        </div>

        {!editing && (
          <div className="space-y-1.5">
            <label htmlFor="proj-initial-sbom" className="text-sm font-medium">
              Initial SBOM (optional)
            </label>
            <Input
              id="proj-initial-sbom"
              type="file"
              accept=".json,application/json"
              onChange={(e) => setInitialSbomFile(e.target.files?.[0] ?? null)}
            />
            <p className="text-xs text-muted-foreground">
              CycloneDX 1.4–1.6 or SPDX 2.2, 2.3 or 3.0 JSON. Imported into the project&apos;s default branch right after creation.
            </p>
          </div>
        )}

        {errorMsg && (
          <div className="rounded-md border border-destructive/30 bg-destructive/5 p-3 text-xs text-destructive">
            {errorMsg}
          </div>
        )}

        <div className="flex justify-end gap-2 pt-2">
          <Button type="button" variant="outline" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" disabled={saveMutation.isPending}>
            {saveMutation.isPending
              ? 'Saving…'
              : editing
                ? 'Save Changes'
                : initialSbomFile
                  ? 'Create & Import SBOM'
                  : 'Create Project'}
          </Button>
        </div>
      </form>
      )}
    </Dialog>
  )
}
