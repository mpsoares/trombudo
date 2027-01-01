import { useMemo, useState } from 'react'
import { applyRegional, fallback, money, resolveRegional, type RegionalDefaults } from '@/lib/format'

function read(key: string) {
  try {
    const data = JSON.parse(localStorage.getItem(key) ?? '{}')
    if (data && typeof data === 'object' && Object.values(data).every(v => typeof v === 'string')) return data as Partial<RegionalDefaults>
  } catch { /* Storage may be disabled or corrupt. */ }
  return {}
}

export function useRegionalDefaults(user: string | null, tenant?: RegionalDefaults | null) {
  const key = 'tromba.regional.' + user
  const personal = useMemo(() => user ? read(key) : {}, [user, key])
  const effective = useMemo(() => resolveRegional(tenant, personal), [tenant, personal])
  applyRegional(effective)
  return { storageKey: key, personal, effective, base: tenant ?? fallback }
}

export function RegionalPreferences({ storageKey, personal, effective, base }: ReturnType<typeof useRegionalDefaults>) {
  const [values, setValues] = useState(personal)
  const [error, setError] = useState(false)
  const pt = effective.language === 'pt-PT'
  const fields = [
    ['language', pt ? 'Idioma' : 'Language', ['en-GB', 'pt-PT']],
    ['timeZone', pt ? 'Fuso horário' : 'Time zone', [...new Set(['UTC', base.timeZone, effective.timeZone, ...Intl.supportedValuesOf('timeZone')])]],
    ['currency', pt ? 'Moeda' : 'Currency', ['EUR', 'GBP', 'USD']],
  ] as const
  const preview = resolveRegional(base, values)
  return <details className="relative">
    <summary className="cursor-pointer text-xs underline">{pt ? 'Região' : 'Region'}</summary>
    <form className="absolute right-0 top-full z-30 mt-3 grid w-64 gap-3 rounded-lg border bg-card p-4 shadow-lg"
      onSubmit={event => {
        event.preventDefault()
        try {
          localStorage.setItem(storageKey, JSON.stringify(values))
          window.location.reload()
        } catch { setError(true) }
      }}>
      <strong>{pt ? 'Preferências neste navegador' : 'Preferences in this browser'}</strong>
      {fields.map(([field, label, options]) => <label key={field}>{label}
        <select className="block w-full rounded border bg-background p-1" value={values[field] ?? ''}
          onChange={event => setValues({ ...values, [field]: event.target.value })}>
          <option value="">{pt ? 'Organização' : 'Tenant'} · {base[field]}</option>
          {options.map(value => <option key={value}>{value}</option>)}
        </select>
      </label>)}
      <small>{new Date().toLocaleString(preview.language, { timeZone: preview.timeZone })} · {money(1234.56, preview.currency, preview.language)}</small>
      <small>{pt ? 'Sem conversão de custos. Os relatórios e emails usam as definições da organização.' : 'No cost conversion. Reports and email use tenant defaults.'}</small>
      {error && <p role="alert">{pt ? 'Armazenamento indisponível.' : 'Browser storage unavailable.'}</p>}
      <button className="rounded bg-primary p-2 text-primary-foreground">{pt ? 'Guardar e recarregar' : 'Save and reload'}</button>
    </form>
  </details>
}
