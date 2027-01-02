import { copyNativeResponse, requestKey } from './analysisRequestIdentity.js'

const MAX_ENTRIES = 48
const TTL_MS = 60_000

// Short-lived reuse for Report Builder only; regular tab requests use the
// backend's cache policy. The owning investigation controls the lifetime.
export function createReportRequestCache() {
  const entries = new Map()

  function remember(path, result, now = Date.now()) {
    const key = requestKey(path)
    if (!key) return
    entries.delete(key)
    if (!['ok', 'no_data', 'partial'].includes(result.api?.status)) return
    if (key.includes('/ioc-reputation/') || key.includes('snapshot_id=')) return
    if (JSON.stringify(result).length > 500000) return
    for (const [name, item] of entries) {
      if (now - item.received > TTL_MS) entries.delete(name)
    }
    entries.set(key, { result: copyNativeResponse(result), received: now })
    while (entries.size > MAX_ENTRIES) entries.delete(entries.keys().next().value)
  }

  function freshEntry(path, now = Date.now()) {
    const key = requestKey(path)
    const entry = entries.get(key)
    const time = Date.parse(entry?.result?.api?.checked_at)
    // Provider timestamps, not just arrival time, determine freshness.
    if (entry && now >= time && now - time <= TTL_MS && now - entry.received <= TTL_MS) {
      return entry
    }
    if (entry) entries.delete(key)
    return null
  }

  function recent(path, now) {
    const entry = freshEntry(path, now)
    return entry ? copyNativeResponse(entry.result) : null
  }

  return {
    remember, recent,
    hasRecent: (path, now) => Boolean(freshEntry(path, now)),
    forget: path => entries.delete(requestKey(path)),
    forgetMatching: matches => {
      for (const key of entries.keys()) if (matches(key)) entries.delete(key)
    },
    clear: () => entries.clear()
  }
}
