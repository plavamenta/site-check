import { requestKey } from './reportRequestCache.js'
import { inScope, normalizeHostname, CNAME_STATUSES } from './hostInventory.js'
import { collectDNSUpdates } from './dnsVerification.js'
import { normalizeIP } from './infrastructureMapping.js'

const usable = raw => ['ok', 'partial', 'no_data'].includes(raw?.api?.status)
export function transferKey(path) {
  if (!path) return null
  try {
    const params = new URL(path, 'http://sitecheck.local').searchParams
    if ([...new Set(params.keys())].some(key => params.getAll(key).length > 1)) return null
    return requestKey(path)
  } catch { return null }
}
export function targetRequest(prefix, domain, value, extra = {}) {
  try {
    const target = new URL(value)
    if (target.hostname !== domain || !['http:', 'https:'].includes(target.protocol) ||
      target.username || target.password || target.port || target.search || target.hash) return null
    return prefix + encodeURIComponent(domain) + '?' + new URLSearchParams({ path: target.pathname || '/', scheme: target.protocol.slice(0, -1), ...extra })
  } catch { return null }
}

// Keep native responses separate from reduced export rows. Only the active
// investigation's most recent generated report is retained; never persist it.
export function createReportTransfer(context, observations, report, discovery = null) {
  const responses = Object.create(null)
  const verification = {}, cnameReports = {}, bgpReports = {}, hostingReports = {}, discoverySources = {}
  const scope = context.scope
  const discoveryRaw = usable(discovery) && discovery.domain === scope ? discovery : null
  for (const { url, method, body, raw } of observations) {
    const key = transferKey(url)
    if (!key || (!usable(raw) && !(url.startsWith('/api/server-side/headers/') && raw?.blocked_response_headers))) continue
    const path = new URL(url, 'http://sitecheck.local')
    if (method === 'POST' && path.pathname === '/api/subdomains/' + encodeURIComponent(scope) + '/verify') {
      try {
        const names = JSON.parse(body).hostnames.filter(name => name !== scope && inScope(name, scope))
        Object.assign(verification, collectDNSUpdates(names, raw))
      } catch { /* invalid batches cannot be imported */ }
      continue
    }
    if (method !== 'GET') continue
    // Never restore short-lived IOC authorization from report history.
    const data = { ...raw }
    delete data.ioc_reputation
    responses[key] = data
    if (path.pathname === '/api/dangling-dns/' + encodeURIComponent(scope)) {
      const name = normalizeHostname(path.searchParams.get('hostname'))
      if (name !== scope && inScope(name, scope) && raw.hostname === name && raw.domain === scope &&
          Object.hasOwn(CNAME_STATUSES, raw.status) && Array.isArray(raw.cname_chain) &&
          Array.isArray(raw.resolvers) && raw.resolvers.every(r => Array.isArray(r.chain))) cnameReports[name] = { report: data }
    }
    for (const [prefix, destination] of [['/api/network/bgp/', bgpReports], ['/api/network/hosting/', hostingReports]]) {
      if (!path.pathname.startsWith(prefix)) continue
      const ip = normalizeIP(decodeURIComponent(path.pathname.slice(prefix.length)))
      if (ip && normalizeIP(raw.ip) === ip) destination[ip] = { report: data }
    }
  }
  if (discoveryRaw) {
    for (const name of discoveryRaw.subdomains || []) {
      if (name !== scope && inScope(name, scope)) discoverySources[name] = discoveryRaw.details?.[name] || []
    }
  }
  return { domain: context.domain, scope, targetURL: context.targetURL, report, responses,
    discovery: discoveryRaw, inventory: { verification, cnameReports, bgpReports, hostingReports, discoverySources } }
}

export function transferredResponse(transfer, url) {
  return transfer?.responses?.[transferKey(url)] || null
}

// The collected prefix is NOT a full discovery snapshot. Pages outside it
// still use the backend's original snapshot and filters.
export function transferredDiscoveryPage(raw, page, pageSize = 15) {
  if (!raw || !Array.isArray(raw.subdomains) || !Number.isInteger(raw.total_matching)) return null
  const totalPages = Math.max(1, Math.ceil(raw.total_matching / pageSize))
  const current = Math.min(page, totalPages)
  const start = (current - 1) * pageSize
  const count = Math.min(pageSize, Math.max(0, raw.total_matching - start))
  if (start + count > raw.subdomains.length) return null
  const names = raw.subdomains.slice(start, start + count)
  return { ...raw, page: current, page_size: pageSize, total_pages: totalPages,
    subdomains: names, details: Object.fromEntries(names.map(name => [name, raw.details?.[name] || []])) }
}

// Only responses for the report's exact scheme/path and option set are able
// to change a panel's selected page. A section-only report is sufficient.
export function targetTransferResponses(transfer, domain, prefixes, extra = {}) {
  const routes = Array.isArray(prefixes) ? prefixes : [prefixes]
  return routes.map(prefix => transfer?.domain === domain
    ? transferredResponse(transfer, targetRequest(prefix, domain, transfer.targetURL, extra))
    : null)
}

export function transferredTarget(transfer, domain, prefixes, extra = {}) {
  return targetTransferResponses(transfer, domain, prefixes, extra).some(Boolean) ? transfer.targetURL : null
}
