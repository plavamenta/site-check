import { ALL_REPORT_ITEMS, projectResult, safeEvidence, safeReportTarget, pick } from './reportDefinitions.js'

// Investigation-local journal of projected evidence, never request bodies or raw
// provider payloads. Bounded memory; nothing is persisted or sent to a new API.
const MAX_CALLS = 200
const MAX_BYTES = 6_000_000
const supersededRows = new WeakSet()

// History still contains superseded calls; live correlations should not use
// them as the most recent observation.
export const isSupersededEvidence = row => supersededRows.has(row)
const special = (key, label, keys) => ({
  key, tab: key.split(':')[0], label, project: raw => pick(raw, keys)
})
function analyses(path, params, raw) {
  const segments = path.split('/').filter(Boolean).map(decodeURIComponent)
  const tail = segments.at(-1)
  const host = ['verify', 'certificate-history', 'dns-history', 'content'].includes(tail) ? segments.at(-2) : tail
  const c = { domain: host, scope: host, query: '', targetURL: 'https://' + host + '/' }
  if (path.startsWith('/api/subdomains/') && tail === 'verify') return ALL_REPORT_ITEMS.filter(i => i.operation === 'verify')
  if (path.startsWith('/api/dangling-dns/')) return ALL_REPORT_ITEMS.filter(i => i.operation === 'cname')
  if (path.startsWith('/api/reverse-ip/') && tail === 'verify') return [special('discovery:reverse-verification', 'Reverse IP DNS verification', ['ip', 'total_checked', 'results'])]
  if (path.startsWith('/api/threat-hunting/ioc-reputation/')) return [special('threat-hunting:ioc-reputation', 'Manual IOC reputation lookup', ['type', 'value', 'provider', 'lookup_kind', 'metrics', 'event_at', 'event_label'])]
  return ALL_REPORT_ITEMS.filter(item => {
    if (item.ipPrefix) {
      if (item.ipPrefix === '/api/reputation/threatfox/') return path === item.ipPrefix + encodeURIComponent(host) &&
        (raw.lookup_kind === 'ip' || host.includes(':') || /^\d+(\.\d+){3}$/.test(host))
      return path === item.ipPrefix + encodeURIComponent(host)
    }
    if (item.key === 'reputation:threatfox' && (host.includes(':') || /^\d+(\.\d+){3}$/.test(host))) return false
    if (item.key === 'reputation:virustotal-domain' && params.has('url')) return false
    if (item.key === 'reputation:virustotal-url' && !params.has('url')) return false
    if (item.key === 'network:base' && path === '/api/domain/' + encodeURIComponent(host)) return true
    return item.url && new URL(item.url(c), 'http://sitecheck.local').pathname === path
  })
}
function observedTarget(path, params, raw) {
  if (params.has('url')) return safeReportTarget(params.get('url'))
  if (params.has('hostname')) return safeEvidence(params.get('hostname'))
  const host = path.split('/').at(-1)
  if (params.has('path') && ['http', 'https'].includes(params.get('scheme'))) {
    return safeReportTarget(params.get('scheme') + '://' + decodeURIComponent(host) + params.get('path'))
  }
  if (raw.api.target) return safeReportTarget(raw.api.target)
  const target = ['verify', 'certificate-history', 'dns-history', 'content'].includes(host)
    ? path.split('/').at(-2) : host
  return safeEvidence(decodeURIComponent(target))
}
export function createCollectedEvidence() {
  let sequence = 0
  let dropped = 0
  let bytes = 0
  let entries = []
  let revision = 0
  const listeners = new Set()

  function notifyCollected() {
    revision++
    for (const listener of listeners) listener()
  }

  function reset() {
    sequence = dropped = bytes = 0
    entries = []
    notifyCollected()
  }

  function append(requestPath, raw, current = true) {
    try {
      const url = new URL(requestPath, 'http://sitecheck.local')
      if (url.origin !== 'http://sitecheck.local' || !url.pathname.startsWith('/api/')) return
      const items = analyses(url.pathname, url.searchParams, raw)
      if (!items.length) return // non-analysis metadata, e.g. scope validation
      const call = ++sequence
      const rows = items.map(item => {
        let evidence = raw
        if (item.operation === 'subdomains') evidence = { ...raw, included_count: raw.subdomains?.length || 0 }
        let row
        try { row = projectResult(item, evidence, true) } catch {
          row = { key: item.key, tab: item.tab, label: item.label, target: safeReportTarget(raw.api.target),
            source: raw.api.source, status: 'unavailable', provider_status: raw.api.status,
            checked_at: raw.api.checked_at, cached: raw.api.cached, reused: true,
            warnings: ['The selected evidence could not be interpreted.'], error: safeEvidence(raw.api.error), data: {} }
        }
        const target = observedTarget(url.pathname, url.searchParams, raw)
        const qualifiers = []
        if (raw.page != null && item.operation === 'subdomains') {
          qualifiers.push('Page ' + raw.page + ' / ' + raw.total_pages)
          row.data = { ...row.data, page: raw.page, page_size: raw.page_size, total_pages: raw.total_pages,
            dynamic_hidden: url.searchParams.get('hide_dynamic') === 'true',
            interesting_only: url.searchParams.get('interesting') === 'true',
            provider_filter: safeEvidence(url.searchParams.get('provider')) }
          if (url.searchParams.get('search')) qualifiers.push('Search-filtered page')
        }
        if (url.searchParams.has('resolver')) qualifiers.push('Resolver: ' + safeEvidence(url.searchParams.get('resolver')))
        if (url.pathname.startsWith('/api/client-side/resources/')) qualifiers.push(url.searchParams.get('include_third_party') === 'true' ? 'Cross-origin enabled' : 'Same-origin', url.searchParams.get('lookup_advisories') === 'true' ? 'OSV requested' : 'OSV not requested')
        if (url.pathname.startsWith('/api/threat-hunting/scripts/')) qualifiers.push(url.searchParams.get('include_third_party') === 'true' ? 'Cross-origin enabled' : 'Same-origin')
        return { ...row, base_key: row.key, key: row.key + ':call-' + call,
          target, provider_target: row.target, observation: call,
          label: row.label + (qualifiers.length ? ' · ' + qualifiers.join(' · ') : '') }
      })
      if (!current) for (const row of rows) supersededRows.add(row)
      const size = JSON.stringify(rows).length
      if (size > MAX_BYTES) { dropped++; notifyCollected(); return }
      entries.push({ rows, size })
      bytes += size
      while (entries.length > MAX_CALLS || bytes > MAX_BYTES) {
        bytes -= entries.shift().size
        dropped++
      }
      notifyCollected()
    } catch {
      // Reporting must never interfere with the original analysis request.
      dropped++
      notifyCollected()
    }
  }
  function appendFailure(path, error, current = true) {
    append(path, { api: {
      target: null, source: 'Site/Check API', checked_at: new Date().toISOString(), cached: null,
      status: error.apiStatus || 'error', warnings: [],
      error: { code: error.code || 'REQUEST_FAILED', message: error.message || 'Request failed.' }
    } }, current)
  }

  function subscribe(listener) {
    listeners.add(listener)
    return () => listeners.delete(listener)
  }

  return {
    append, appendFailure, reset, subscribe,
    revision: () => revision,
    snapshot: () => ({ calls: entries.length, dropped, results: entries.flatMap(entry => entry.rows) })
  }
}

export function buildCollectedReport(domain, snapshot) {
  return { schema_version: 1, mode: 'collected', target: domain, target_url: null,
    investigation_scope: null, generated_at: new Date().toISOString(), cancelled: false,
    collected_calls: snapshot.calls, omitted_calls: snapshot.dropped, results: snapshot.results,
    limitations: [
      'Previously collected evidence only. No new analysis or provider call was made. Multiple URL, IP and scope observations are labeled individually, with their original timestamps.',
      'Only analysis API responses captured during this investigation in this browser session are included. In-memory history is cleared when starting another investigation or reloading the application.',
      'Repeated requests are separate observations, not independent findings. Discovery pages contain only the hostnames previously retrieved, not the entire discovered inventory.',
      'Evidence is bounded and excludes raw HTTP headers, cookie values, script bodies, authorization snapshots and request bodies.',
      ...(snapshot.dropped ? [snapshot.dropped + ' earlier or oversized API observations could not be retained within the journal limits.'] : []),
      'No data, incomplete checks and provider detections do not establish safety or compromise.'
    ] }
}
