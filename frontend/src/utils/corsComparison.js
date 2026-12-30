import { validateTargetURL } from './validateServerTarget.js'

export function comparisonTargets(paths, domain, targetURL) {
  const selected = validateTargetURL(targetURL, domain)
  const unique = new Set()
  for (const line of paths.split(/\r?\n/).map(s => s.trim()).filter(Boolean)) {
    if (!line.startsWith('/') || line.startsWith('//') || /[?#\\\s]/.test(line) || [...line].some(c => c.charCodeAt(0) <= 32 || c.charCodeAt(0) === 127) || line.length > 2048 || /%(?![0-9a-f]{2})/i.test(line))
      throw new Error('Enter relative URL paths only, without queries or fragments.')
    const url = validateTargetURL(selected.origin + line, domain)
    unique.add(url.origin + url.pathname)
  }
  if (unique.size < 2 || unique.size > 5) throw new Error('Enter 2–5 distinct paths.')
  return [...unique]
}

export function corsDifferences(rows) {
  const successful = rows.filter(row => row.report?.status === 'ok' && row.report?.probes?.length >= 2 &&
    row.report.probes.every(p => p.status === 'ok'))
  if (successful.length < 2) return null
  const fingerprint = row => JSON.stringify(row.report.probes.map(p => ({
    origin: p.origin, policy: p.origin_policy, allowOrigin: p.allow_origin || [],
    credentials: p.credentials_advertised, vary: p.vary_origin, http: p.http_status
  })).sort((a, b) => a.origin.localeCompare(b.origin)))
  return new Set(successful.map(fingerprint)).size > 1
}
