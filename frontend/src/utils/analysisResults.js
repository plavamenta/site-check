import { createCollectedEvidence } from './collectedEvidence.js'
import { createReportRequestCache } from './reportRequestCache.js'
import { createRequestOrdering } from './requestOrdering.js'
import { copyNativeResponse, isRefreshRequest, refreshFamily, requestKey, trackNativeResponse } from './analysisRequestIdentity.js'
import { clearAvailability, noteAvailability } from './siteAvailability.js'

const cache = createReportRequestCache()
const journal = createCollectedEvidence()
const ordering = createRequestOrdering()
const newDiscoveryState = () => ({ cache: new Map(), pending: new Map() })
const DNS_CACHE_TTL = 30_000
const DNS_CACHE_LIMIT = 64
let discovery = newDiscoveryState()
let domain = null
let generation = 0

// A single boundary owns the lifetime of reusable responses, projected
// evidence, page availability and shared DNS work.
export function setAnalysisInvestigation(nextDomain, { reset = false } = {}) {
  if (!reset && domain === nextDomain) return
  domain = nextDomain
  generation++
  ordering.clear()
  cache.clear()
  discovery = newDiscoveryState()
  clearAvailability()
  journal.reset()
}

function discoveryHost(key) {
  const match = /^\/api\/discovery\/([^/?]+)$/.exec(key)
  return match ? match[1].toLowerCase() : null
}

function updateSharedDNS(key, report) {
  const host = discoveryHost(key)
  if (!host) return
  discovery.cache.delete(host)
  const observed = Date.parse(report?.api?.checked_at)
  const now = Date.now()
  if (report?.api?.status === 'ok' && !report.error && Array.isArray(report.public_addresses) && report.public_addresses.length &&
      Number.isFinite(observed) && observed <= now && now - observed < DNS_CACHE_TTL) {
    discovery.cache.set(host, {
      data: copyNativeResponse(report),
      expiresAt: observed + DNS_CACHE_TTL
    })
    while (discovery.cache.size > DNS_CACHE_LIMIT) {
      discovery.cache.delete(discovery.cache.keys().next().value)
    }
  }
}

function invalidateFamily(key) {
  const family = refreshFamily(key)
  const matches = candidate => refreshFamily(candidate) === family
  ordering.invalidate(matches)
  cache.forgetMatching(matches)
  if (family.startsWith('addresses:')) {
    const host = family.slice('addresses:'.length)
    discovery.cache.delete(host)
    // In-flight waiters may settle, but a new lookup must not join an old
    // operation whose snapshot is being refreshed.
    discovery.pending.delete(host)
  }
}

export function beginAnalysisRequest(path, method = 'GET') {
  const started = generation
  const key = method.toUpperCase() === 'GET' ? requestKey(path) : null
  if (key && isRefreshRequest(path)) invalidateFamily(key)
  const ticket = key ? ordering.begin(key) : null
  let settled = false

  function finish(outcome, value) {
    if (settled) return
    settled = true
    const latest = ticket?.finish(outcome) ?? true
    if (outcome === 'publish' && ticket) trackNativeResponse(value, ticket)
    if (started !== generation || outcome === 'cancel') return

    // Superseded calls remain historical evidence, but cannot affect
    // current cache, availability or subsequent native report imports.
    if (latest) {
      if (outcome === 'publish') {
        if (key) {
          cache.remember(key, value)
          updateSharedDNS(key, value)
          noteAvailability(path, value)
        }
      } else if (key) {
        cache.forget(key)
        updateSharedDNS(key, null)
      }
    }
    if (domain) {
      if (outcome === 'publish') journal.append(path, value, latest)
      else journal.appendFailure(path, value, latest)
    }
  }

  return {
    publish: report => finish('publish', report),
    fail: error => finish('fail', error),
    cancel: () => finish('cancel')
  }
}

export const recentReportRequest = cache.recent
export const hasRecentReportRequest = cache.hasRecent
export const subscribeCollected = journal.subscribe
export const collectedRevision = journal.revision
export const collectedSnapshot = target => target === domain && domain
  ? journal.snapshot()
  : { calls: 0, dropped: 0, results: [] }

// Pending operations retain their original maps. They cannot populate or
// delete an entry in the next investigation, even for the same hostname.
export const discoveryRequestState = () => discovery
