// Short-lived in-memory reuse of exact, successful GET responses for Report
// Builder only. Normal tab requests ALWAYS use the existing API/cache policy.
const entries = new Map()
const MAX_ENTRIES = 48
let generation = 0
export function reportCacheGeneration() { return generation }
export function requestKey(path) {
  const url = new URL(path, 'http://sitecheck.local')
  if (url.origin !== 'http://sitecheck.local' || !url.pathname.startsWith('/api/')) return null
  url.searchParams.delete('refresh')
  if (url.pathname.startsWith('/api/dns-records/') && url.searchParams.get('resolver') === 'cloudflare') url.searchParams.delete('resolver')
  for (const [key, value] of [...url.searchParams]) {
    if (value === '' || (['hide_dynamic', 'interesting', 'include_third_party'].includes(key) && value === 'false')) url.searchParams.delete(key)
  }
  url.searchParams.sort()
  return url.pathname + url.search
}
export function rememberReportRequest(path, result, now = Date.now()) {
  const key = requestKey(path)
  if (!key) return
  entries.delete(key)
  if (!['ok', 'no_data', 'partial'].includes(result.api?.status)) return
  // Snapshot authorization tokens and IOC lookup results are not reusable.
  if (key.includes('/ioc-reputation/') || key.includes('snapshot_id=')) return
  if (JSON.stringify(result).length > 500000) return
  for (const [name, item] of entries) if (now - item.received > 60000) entries.delete(name)
  // Short-lived IOC authorization is never retained for report reuse.
  const observation = { ...result }
  delete observation.ioc_reputation
  entries.set(key, { result: observation, received: now })
  while (entries.size > MAX_ENTRIES) entries.delete(entries.keys().next().value)
}
export function recentReportRequest(path, now = Date.now()) {
  const entry = entries.get(requestKey(path))
  const time = Date.parse(entry?.result?.api?.checked_at)
  // Never consider old provider observations fresh merely because they were
  // received recently. The backend retains its own authoritative TTL policies.
  if (entry && now >= time && now - time <= 60000 && now - entry.received <= 60000) return entry.result
  if (entry) entries.delete(requestKey(path))
  return null
}
export function clearReportRequests() { entries.clear(); generation++ }

export function forgetReportRequest(path) { entries.delete(requestKey(path)) }
