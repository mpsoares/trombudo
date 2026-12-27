/** NVD asks applications that use its API to show this text. */
export const nvdNotice = 'This product uses the NVD API but is not endorsed or certified by the NVD.'

// Treat identifiers from uploaded scans as data, never as URL fragments or hostnames.
export function referenceLinks(id: string, license: boolean) {
  if (license) {
    if (!/^[A-Za-z0-9][A-Za-z0-9.-]*$/.test(id) ||
        /^(?:LicenseRef-|DocumentRef-|UNKNOWN$|UNLICENSED$|NOASSERTION$|NONE$|PROPRIETARY$|OTHER$)/i.test(id)) {
      return []
    }
    return [{ source: 'SPDX', url: `https://spdx.org/licenses/${id}.html` }]
  }

  const osv = { source: 'OSV', url: `https://osv.dev/vulnerability/${id}` }
  if (/^CVE-[0-9]{4}-[0-9]{4,}$/i.test(id)) {
    const cve = id.toUpperCase()
    return [
      { source: 'NVD', url: `https://nvd.nist.gov/vuln/detail/${cve}` },
      { ...osv, url: `https://osv.dev/vulnerability/${cve}` },
    ]
  }
  if (/^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$/i.test(id)) {
    const ghsa = 'GHSA-' + id.slice(5).toLowerCase()
    return [
      { source: 'GitHub', url: `https://github.com/advisories/${ghsa}` },
      { ...osv, url: `https://osv.dev/vulnerability/${ghsa}` },
    ]
  }
  return /^(?:OSV|MAL|PYSEC|RUSTSEC)-[a-z0-9]+(?:-[a-z0-9]+)*$/i.test(id) ? [osv] : []
}
