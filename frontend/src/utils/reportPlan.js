import { apiRequest } from '../api/client.js'
import { hasRecentReportRequest, recentReportRequest } from './analysisResults.js'
import { inheritObservationOrder, requestKey, withRefresh } from './analysisRequestIdentity.js'
import { createReportTransfer } from './reportTransfer.js'
import { inScope } from './hostInventory.js'
import { SUBDOMAIN_LIMITS, DNS_CHECK_LIMITS, validLimit, enc, array, urls, usable, projectResult, unavailable, pick, safeEvidence, EXPORT_LIMIT_WARNING } from './reportDefinitions.js'
export { ALL_REPORT_ITEMS, REPORT_GROUPS, TEMPLATES, QUICK_SCAN, SUBDOMAIN_LIMITS, DNS_CHECK_LIMITS, reportContext, safeEvidence } from './reportDefinitions.js'

// An address is "verified" only when this run resolved the name again.
export function classifyVerification(context, fresh) {
  const keep = row => pick(row, ['domain', 'status', 'ipv4', 'ipv6', 'public_addresses', 'verified_at'])
  const earlier = new Map(Object.values(context.verification || {})
    .filter(v => v?.status === 'Resolved' && inScope(v.domain, context.scope)).map(v => [v.domain, v]))
  const attempted = new Set(array(fresh?.attempted_hostnames))
  const current = new Map(array(fresh?.results).filter(r => r?.domain && inScope(r.domain, context.scope)).map(r => [r.domain, r]))
  const groups = { verified: [], historical: [], recheck_failed: [] }
  for (const domain of new Set([...current.keys(), ...earlier.keys()])) {
    const now = current.get(domain)
    const previous = earlier.get(domain)
    const failed = now ? now.status !== 'Resolved' && (!['NXDOMAIN', 'No A/AAAA'].includes(now.status) || Object.keys(now.errors || {}).length > 0) : attempted.has(domain)
    if (now?.status === 'Resolved') groups.verified.push(keep(now))
    else if (failed) {
      if (previous) groups.recheck_failed.push({ domain, recheck: now?.status || 'No response', previous: keep(previous) })
    } else if (previous) groups.historical.push({ ...keep(previous), recheck: now?.status || 'Not rechecked', rechecked_at: now?.verified_at })
  }
  return groups
}

// Mirrors the request plan of runReport without sending anything. Rows that
// share a URL count once; the number of DNS checks depends on what discovery
// finds, so those are reported as a range.
export function estimateRequests(items, context, { recent = hasRecentReportRequest, addresses = {} } = {}) {
  const calls = new Set()
  const reused = new Set()
  const add = url => (recent(url) ? reused : calls).add(requestKey(url) || url)
  const has = operation => items.some(item => item.operation === operation)
  let least = 0
  let most = 0
  if (has('subdomains') || has('verify') || has('cname')) {
    const discoveryLimit = discoverySize(items, context)
    add(urls.subdomains({ ...context, discoveryLimit }))
    most += Math.ceil(discoveryLimit / Math.min(discoveryLimit, 250)) - 1
  }
  const dnsLimit = validLimit(context.dnsCheckLimit, DNS_CHECK_LIMITS)
  if (has('verify')) { least += 1; most += Math.ceil(dnsLimit / 15) }
  if (has('cname')) { least += 1; most += dnsLimit }
  for (const item of items) {
    if (item.operation === 'mapping') add(urls.addresses(context))
    else if (item.ipPrefix) {
      const host = item.targetIP ? context.domain : context.scope
      add(item.targetIP ? urls.targetAddresses(context) : urls.addresses(context))
      const ip = (item.targetIP ? context.targetIP : context.scopeIP) || addresses[host]?.[0]
      if (ip || !addresses[host]) add(item.ipPrefix + (ip ? enc(ip) : '?' + host))
    } else if (item.url && item.operation !== 'subdomains') add(item.url(context))
  }
  return { min: calls.size + least, max: calls.size + most, reused: reused.size }
}

function discoverySize(items, context) {
  const listSelected = items.some(i => i.operation === 'subdomains')
  const dnsSelected = items.some(i => ['verify', 'cname'].includes(i.operation))
  return Math.max(listSelected ? validLimit(context.subdomainLimit, SUBDOMAIN_LIMITS) : 0,
    dnsSelected ? validLimit(context.dnsCheckLimit, DNS_CHECK_LIMITS) : 0, 15)
}

// Central orchestration; the existing backend endpoints are authoritative for
// validation, provider TTL, SSRF/redirect policy and failure semantics.
function boundedEvidence(value, warnings) {
  const bounds = { truncated: false }
  const data = safeEvidence(value, 0, false, bounds)
  if (bounds.truncated) warnings.unshift(EXPORT_LIMIT_WARNING)
  return data
}

export async function runReport(items, context, { signal, onUpdate = () => {}, onTransfer = () => {}, request = apiRequest, recent = recentReportRequest, concurrency = 3, retry = false } = {}) {
  if (items.some(item => item.external) && !context.consent) throw new Error('Confirm sharing public indicators with reputation providers first.')
  const subdomainLimit = validLimit(context.subdomainLimit, SUBDOMAIN_LIMITS)
  const dnsCheckLimit = validLimit(context.dnsCheckLimit, DNS_CHECK_LIMITS)
  const discoveryLimit = discoverySize(items, context)
  const discoveryContext = { ...context, discoveryLimit }
  const dedup = new Map()
  const observations = []
  const usedIPs = {}
  let collectedDiscovery = null
  const queue = []
  let active = 0
  function pump() {
    while (active < concurrency && queue.length) {
      const next = queue.shift()
      if (signal?.aborted) { next.reject(new DOMException('Cancelled', 'AbortError')); continue }
      active++
      Promise.resolve().then(next.fn).then(next.resolve, next.reject).finally(() => { active--; pump() })
    }
  }
  const limited = fn => new Promise((resolve, reject) => { queue.push({ fn, resolve, reject }); pump() })
  // A retry asks the backend to skip its cache; observations keep the plain URL.
  function lookup(url, options = {}, fresh = false) {
    const key = JSON.stringify([options.method || 'GET', requestKey(url) || url, options.body || null, fresh])
    if (!dedup.has(key)) {
      const cached = fresh || options.method || signal?.aborted ? null : recent(url)
      const sent = !options.method ? withRefresh(url, fresh) : url
      const promise = cached ? Promise.resolve({ raw: cached, reused: true }) : limited(async () => ({
        raw: await request(sent, { ...options, signal, keepReport: true }), reused: false
      }))
      dedup.set(key, promise.then(result => {
        if (signal?.aborted) throw new DOMException('Cancelled', 'AbortError')
        observations.push({ url, method: options.method || 'GET', body: options.body, raw: result.raw })
        return result
      }))
    }
    return dedup.get(key)
  }
  async function addresses(target) {
    const { raw } = await lookup(target ? urls.targetAddresses(context) : urls.addresses(context), {}, retry)
    return usable(raw) ? array(raw.public_addresses) : []
  }
  // One stable snapshot for all pages and dependent DNS checks.
  let discoveryPromise
  function discover() {
    if (!discoveryPromise) discoveryPromise = (async () => {
      const first = await lookup(urls.subdomains(discoveryContext), {}, retry)
      if (!usable(first.raw)) return first
      const names = new Set()
      const details = Object.create(null)
      const append = raw => {
        for (const name of array(raw.subdomains)) {
          if (typeof name !== 'string' || name === context.scope || !inScope(name, context.scope) || names.size >= discoveryLimit) continue
          names.add(name)
          details[name] = array(raw.details?.[name])
        }
      }
      append(first.raw)
      const expected = Math.min(discoveryLimit, Number.isInteger(first.raw.total_matching)
        ? first.raw.total_matching : names.size)
      const snapshot = first.raw.snapshot_id
      const warnings = [...first.raw.api.warnings]
      let incomplete = first.raw.api.status === 'partial'
      const pageSize = Math.min(discoveryLimit, 250)
      let reused = first.reused
      let cached = first.raw.api.cached
      for (let page = 2; page <= Math.ceil(expected / pageSize); page++) {
        try {
          if (!/^[a-f0-9]{32}$/.test(snapshot || '')) throw new Error('Discovery snapshot unavailable.')
          const next = await lookup(urls.subdomains(discoveryContext, page, snapshot))
          if (!usable(next.raw) || next.raw.snapshot_id !== snapshot || next.raw.page !== page ||
              next.raw.total_matching !== first.raw.total_matching || next.raw.domain !== first.raw.domain ||
              next.raw.page_size !== pageSize || next.raw.total_pages !== first.raw.total_pages) {
            throw new Error('Discovery snapshot changed or a page was unavailable.')
          }
          append(next.raw)
          warnings.push(...next.raw.api.warnings)
          incomplete ||= next.raw.api.status === 'partial'
          reused &&= next.reused
          if (next.raw.api.cached !== true) cached = false
        } catch (error) {
          incomplete = true
          warnings.push('Additional discovery pages could not be collected: ' + error.message)
          break
        }
      }
      if (names.size < expected) {
        incomplete = true
        warnings.push('Only ' + names.size + ' of ' + expected + ' requested matching hostnames were collected.')
      }
      const aggregated = { raw: { ...first.raw, subdomains: [...names], details,
        api: { ...first.raw.api, cached, warnings: [...new Set(warnings)], status: incomplete ? 'partial' : names.size ? 'ok' : 'no_data' } }, reused }
      collectedDiscovery = inheritObservationOrder(first.raw, aggregated.raw)
      return aggregated
    })()
    return discoveryPromise
  }
  async function subdomains() {
    const { raw } = await discover()
    if (!usable(raw)) throw Object.assign(new Error(raw.api.error?.message || 'Subdomain discovery did not return usable evidence.'), { apiStatus: raw.api.status })
    return { names: array(raw.subdomains).slice(0, dnsCheckLimit), discovery: raw.api }
  }
  let verificationPromise
  function verify() {
    if (!verificationPromise) verificationPromise = (async () => {
      const { names, discovery } = await subdomains()
      if (!names.length) return { raw: { requested_limit: dnsCheckLimit, attempted_count: 0, attempted_hostnames: [], total_checked: 0, results: [],
        api: { ...discovery, warnings: [...discovery.warnings, 'No discovered hostnames to check.'] } }, reused: false }
      const batches = []
      for (let index = 0; index < names.length; index += 15) batches.push(names.slice(index, index + 15))
      const results = await Promise.allSettled(batches.map(hostnames =>
        lookup('/api/subdomains/' + enc(context.scope) + '/verify', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ hostnames }) })))
      const reports = results.filter(r => r.status === 'fulfilled').map(r => r.value.raw)
      const observed = reports.filter(usable)
      const rows = observed.flatMap(raw => array(raw.results))
      const total = observed.reduce((sum, raw) => sum + (raw.total_checked ?? array(raw.results).length), 0)
      const failed = reports.find(raw => !usable(raw))
      const rejected = results.filter(r => r.status === 'rejected')
      const complete = observed.length === batches.length && observed.every(raw => raw.api.status !== 'partial') && total >= names.length
      const status = complete ? (discovery.status === 'partial' ? 'partial' : observed.every(raw => raw.api.status === 'no_data') ? 'no_data' : 'ok')
        : observed.length ? 'partial' : signal?.aborted ? 'cancelled' : failed?.api.status || rejected[0]?.reason?.apiStatus || 'error'
      const warnings = [...discovery.warnings, ...reports.flatMap(raw => [...raw.api.warnings, ...(raw.api.error ? [raw.api.error.message] : [])]),
        ...rejected.map(r => r.reason?.message || 'DNS batch did not complete.')]
      if (!complete) warnings.push('DNS verification incomplete: ' + total + ' of ' + names.length + ' hostnames checked.')
      return { raw: { requested_limit: dnsCheckLimit, attempted_count: names.length, attempted_hostnames: names, total_checked: total, results: rows,
        api: { target: context.scope, source: reports[0]?.api.source || 'DNS verification', status,
          checked_at: reports.map(raw => raw.api.checked_at).filter(Boolean).sort().at(-1) || null,
          cached: reports.length ? reports.every(raw => raw.api.cached === true) : null, warnings: [...new Set(warnings)],
          error: observed.length ? null : failed?.api.error || { code: 'VERIFICATION_INCOMPLETE', message: 'DNS verification did not return evidence.' } } }, reused: false }
    })()
    return verificationPromise
  }
  async function execute(item) {
    if (signal?.aborted) return unavailable(item, context.domain, 'Cancelled before execution.', 'cancelled')
    onUpdate(item.key, 'checking')
    try {
      if (item.operation === 'manual') {
        const saved = context.manualEvidence
        const warnings = ['Historical manual evidence; not rechecked. See individual timestamps.']
        return saved?.length ? { key: item.key, tab: item.tab, label: item.label, status: 'partial', target: context.targetURL, source: 'Previously saved manual IOC lookups', checked_at: null, cached: null, reused: true, warnings, error: null, data: boundedEvidence(saved, warnings) }
          : unavailable(item, context.targetURL, 'No saved manual IOC reputation evidence for this exact page. Run it manually in Script Threat Hunting.')
      }
      if (item.operation === 'mapping') {
        const apex = await lookup(urls.addresses(context), {}, retry)
        const ips = usable(apex.raw) ? array(apex.raw.public_addresses) : []
        let fresh = null
        let verificationFailed = false
        if (items.some(i => i.operation === 'verify')) {
          try { fresh = await verify() } catch { verificationFailed = true }
        }
        const groups = classifyVerification(context, fresh?.raw)
        const any = ips.length || Object.values(groups).some(list => list.length)
        const scopeObserved = usable(apex.raw)
        const warnings = ['Mapping includes scope addresses and scoped DNS verification only; host enrichment is a separate check.']
        if (verificationFailed) warnings.push('DNS verification did not complete.')
        if (fresh?.raw.api.warnings) warnings.push(...fresh.raw.api.warnings)
        if (groups.historical.length) warnings.push(groups.historical.length + ' earlier hostname result(s) are historical: they were not confirmed by this run.')
        if (groups.recheck_failed.length) warnings.push(groups.recheck_failed.length + ' recheck(s) failed; earlier addresses are shown as unconfirmed.')
        return { key: item.key, tab: item.tab, label: item.label, status: !scopeObserved ? (any ? 'partial' : apex.raw.api.status)
            : apex.raw.api.status === 'partial' || verificationFailed || (fresh && !['ok', 'no_data'].includes(fresh.raw.api.status)) || groups.recheck_failed.length || groups.historical.some(row => row.recheck === 'Not rechecked') ? 'partial' : any ? 'ok' : 'no_data', target: context.scope, source: 'Collected DNS observations', checked_at: apex.raw.api.checked_at,
          cached: apex.raw.api.cached, warnings, error: scopeObserved || any ? null : apex.raw.api.error, data: boundedEvidence({ scope_addresses: ips, ...groups }, warnings) }
      }
      if (item.operation === 'subdomains') {
        const { raw, reused } = await discover()
        const names = array(raw.subdomains).slice(0, subdomainLimit)
        return projectResult(item, inheritObservationOrder(raw, { ...raw, requested_limit: subdomainLimit, included_count: names.length,
          subdomains: names, details: Object.fromEntries(names.map(name => [name, array(raw.details?.[name])])) }), reused)
      }
      if (item.operation === 'verify' || item.operation === 'cname') {
        if (item.operation === 'verify') {
          const { raw, reused } = await verify()
          return projectResult(item, raw, reused)
        }
        const { names, discovery } = await subdomains()
        if (!names.length) return { ...unavailable(item, context.scope, 'No discovered hostnames to check.'), status: discovery.status,
          checked_at: discovery.checked_at, cached: discovery.cached, error: null, warnings: [...discovery.warnings, 'No discovered hostnames to check.'] }
        const results = await Promise.allSettled(names.map(hostname => lookup('/api/dangling-dns/' + enc(context.scope) + '?' + new URLSearchParams({ hostname }), {}, retry)))
        const rows = results.map((result, index) => result.status === 'fulfilled' ? projectResult(item, result.value.raw, result.value.reused) : { target: names[index], status: result.reason?.name === 'AbortError' ? 'cancelled' : result.reason?.apiStatus || 'error', error: { message: result.reason?.message || 'CNAME lookup did not complete.' } })
        const count = rows.filter(r => ['ok', 'no_data'].includes(r.status)).length
        const partial = rows.some(r => ['ok', 'no_data', 'partial'].includes(r.status))
        return { key: item.key, tab: item.tab, label: item.label, target: context.scope, source: 'Multi-resolver CNAME checks', status: count === rows.length ? (discovery.status === 'partial' ? 'partial' : rows.every(r => r.status === 'no_data') ? 'no_data' : 'ok') : partial ? 'partial' : rows.every(r => r.status === rows[0].status) ? rows[0].status : 'unavailable',
          checked_at: rows.map(r => r.checked_at).filter(Boolean).sort().at(-1) || null, cached: rows.every(r => r.cached === true), warnings: [...new Set([...discovery.warnings, ...rows.flatMap(r => [...(r.warnings || []), ...(r.error ? [r.error.message] : [])]), 'Checked up to ' + dnsCheckLimit + ' non-dynamic discovered names.'])], error: partial ? null : { code: 'CNAME_INCOMPLETE', message: 'CNAME checks incomplete.' }, data: { requested_limit: dnsCheckLimit, attempted_count: names.length, results: rows } }
      }
      let url = item.url?.(context)
      const notes = []
      if (item.ipPrefix) {
        const ips = await addresses(item.targetIP)
        // An address the user picked is checked even if DNS rotation has since
        // returned a different set.
        const preferred = item.targetIP ? context.targetIP : context.scopeIP
        const ip = preferred || ips[0]
        if (!ip) return unavailable(item, context.scope, 'No matching public IP was returned by DNS.')
        usedIPs[item.targetIP ? 'target' : 'scope'] = ip
        if (preferred && !ips.includes(preferred)) notes.push('The selected address ' + preferred + ' was not in the latest DNS answer.')
        else if (ips.length > 1) notes.push('One of ' + ips.length + ' public addresses was checked: ' + ip + '.')
        url = item.ipPrefix + enc(ip)
      }
      const { raw, reused } = await lookup(url, {}, retry)
      const projected = projectResult(item, raw, reused)
      return notes.length ? inheritObservationOrder(projected, { ...projected, warnings: [...projected.warnings, ...notes] }) : projected
    } catch (error) {
      return unavailable(item, context.domain, signal?.aborted ? 'Cancelled.' : error.message || 'Lookup failed.', signal?.aborted ? 'cancelled' : error.apiStatus || 'error')
    }
  }
  const results = await Promise.all(items.map(async item => {
    const result = await execute(item)
    onUpdate(item.key, result.status, result)
    return result
  }))
  const report = { schema_version: 1, target: context.domain, target_url: context.targetURL, investigation_scope: context.scope,
    subdomain_limit: subdomainLimit, dns_check_limit: dnsCheckLimit, ip_choice: usedIPs, generated_at: new Date().toISOString(), cancelled: Boolean(signal?.aborted), results,
    limitations: ['Selected sections only. Shared endpoints may collect related observations; evidence is bounded to 100 array entries, 150 object fields and 1,000 characters per string, except Subfinder results (up to 1,000 hostnames and their sources).', 'The report contains bounded evidence, not raw HTTP headers, cookie values, JavaScript bodies or full provider payloads.', 'Subfinder lists up to ' + subdomainLimit + ' non-dynamic hostnames; selected DNS verification and CNAME checks use up to ' + dnsCheckLimit + '. Reverse IP uses the first provider page.', 'IP-based checks use the selected or first returned public address; the exact IP is recorded per result.', 'Script collection is static and same-origin only; no automated IOC reputation submission or lookup.', 'Provider status, missing data and heuristics are not proof of safety or compromise.'] }
  onTransfer(createReportTransfer(context, observations, report, collectedDiscovery))
  return report
}
