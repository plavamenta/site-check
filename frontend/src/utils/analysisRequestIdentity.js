const API_ORIGIN = 'http://sitecheck.local'
const refreshValues = new Set(['1', 'true', 'on', 'yes', 't', 'y'])
const nonRefreshValues = new Set(['0', 'false', 'off', 'no', 'f', 'n'])

export function isRefreshRequest(path) {
  try {
    const url = new URL(path, API_ORIGIN)
    return url.origin === API_ORIGIN && url.searchParams.getAll('refresh').length === 1 &&
      refreshValues.has(url.searchParams.get('refresh').toLowerCase())
  } catch { return false }
}

// An explicit refresh changes freshness, not the identity of the observation.
export function withRefresh(path, refresh) {
  if (refresh !== true) return path
  try {
    const url = new URL(path, API_ORIGIN)
    if (url.origin !== API_ORIGIN || !requestKey(path)) return path
    url.searchParams.set('refresh', 'true')
    return url.pathname + url.search
  } catch { return path }
}

// Cache families reflect shared backend snapshots. A Subfinder refresh
// supersedes unpinned pages and old snapshot entries for that same domain;
// DNS discovery and comparison both use the same multi-resolver snapshot.
export function refreshFamily(key) {
  const pathname = key.split('?')[0]
  const subfinder = /^\/api\/subdomains\/([^/]+)$/.exec(pathname)
  if (subfinder) return 'subfinder:' + subfinder[1].toLowerCase()
  const dns = /^\/api\/(?:discovery|dns-comparison)\/([^/]+)$/.exec(pathname)
  if (dns) return 'addresses:' + dns[1].toLowerCase()
  return key
}

// Keep private order metadata out of exported reports and API fields.
const observationOrder = new WeakMap()

export function trackNativeResponse(raw, ticket) {
  observationOrder.set(raw, ticket)
}

export function inheritObservationOrder(source, destination) {
  const ticket = observationOrder.get(source)
  if (ticket) observationOrder.set(destination, ticket)
  return destination
}

export function canImportObservation(raw) {
  return Boolean(raw && (observationOrder.get(raw)?.importable() ?? true))
}

// Exact API observation identity; reject ambiguous parameters rather than
// accidentally sharing responses for different requests.
export function requestKey(path) {
  if (!path) return null
  try {
    const url = new URL(path, API_ORIGIN)
    if (url.origin !== API_ORIGIN || url.username || url.password || url.hash ||
        !url.pathname.startsWith('/api/')) return null
    const keys = [...url.searchParams.keys()]
    if (new Set(keys).size !== keys.length) return null
    const refresh = url.searchParams.get('refresh')?.toLowerCase()
    if (refresh !== undefined && !refreshValues.has(refresh) && !nonRefreshValues.has(refresh)) return null
    url.searchParams.delete('refresh')
    if (url.pathname.startsWith('/api/dns-records/') && url.searchParams.get('resolver') === 'cloudflare') {
      url.searchParams.delete('resolver')
    }
    // Remove only parameters whose backend default is known to be equivalent.
    const webTarget = /^\/api\/(?:server-side\/(?:headers|cors|cors-preflight)|client-side(?:\/resources)?|threat-hunting\/scripts)\/[^/]+$/.test(url.pathname)
    const defaults = url.pathname.startsWith('/api/subdomains/')
      ? { search: '', provider: '', hide_dynamic: 'false', interesting: 'false' }
      : url.pathname.startsWith('/api/client-side/resources/')
        ? { include_third_party: 'false', lookup_advisories: 'false' }
        : url.pathname.startsWith('/api/threat-hunting/scripts/')
          ? { include_third_party: 'false' }
          : {}
    if (webTarget) Object.assign(defaults, { path: '/', scheme: 'https' })
    for (const [key, value] of Object.entries(defaults)) {
      if (url.searchParams.get(key) === value) url.searchParams.delete(key)
    }
    url.searchParams.sort()
    return url.pathname + url.search
  } catch {
    return null
  }
}

// Native observations are independent of mutable panel state. Authorization
// for a live IOC lookup is never part of reusable report evidence.
export function copyNativeResponse(raw) {
  const observation = { ...raw }
  delete observation.ioc_reputation
  return inheritObservationOrder(raw, structuredClone(observation))
}
