import { useState } from 'react'
import { useAnalysisRequest } from './useAnalysisRequest'
import { useReportHydration } from './useReportTransfer'
import { apiRequest } from '../api/client'

export const WILDCARD_STATUSES = {
  observed: ['Wildcard-like DNS observed', 'dns-unknown'],
  not_observed: ['No A/AAAA wildcard observed', 'dns-resolved'],
  inconclusive: ['Lookup inconclusive', 'dns-unknown']
}

function normalize(name) {
  return String(name || '').trim().toLowerCase().replace(/\.$/, '')
}

function sameAddresses(left, right) {
  if (!Array.isArray(left) || !Array.isArray(right)) return false
  const a = new Set(left)
  const b = new Set(right)
  return a.size === b.size && [...a].every(value => b.has(value))
}

export function matchesWildcard(name, info, report) {
  if (report?.status !== 'observed' || !report.signature ||
      info?.status !== 'Resolved' || Object.keys(info.errors || {}).length) {
    return false
  }

  const scope = normalize(report.scope)
  const hostname = normalize(name)
  const suffix = '.' + scope
  if (!scope || !hostname.endsWith(suffix)) return false

  const child = hostname.slice(0, -suffix.length)
  if (!child || child.includes('.')) return false

  const { ipv4, ipv6 } = report.signature
  if (!ipv4?.length && !ipv6?.length) return false

  return sameAddresses(info.ipv4, ipv4) && sameAddresses(info.ipv6, ipv6)
}

function initialState(scope) {
  return { scope, report: null, failure: null }
}

export function useWildcardDNS(domain) {
  const scope = normalize(domain)
  const [state, setState] = useState(() => initialState(scope))
  const { pending, run } = useAnalysisRequest(scope, Boolean(scope))
  const loading = Boolean(pending)
  const current = state.scope === scope ? state : initialState(scope)
  useReportHydration(['/api/wildcard-dns/' + encodeURIComponent(scope)], ([data]) => {
    if (data?.scope === scope && Object.hasOwn(WILDCARD_STATUSES, data.status) && Array.isArray(data.resolvers)) {
      setState({ ...initialState(scope), report: data })
    }
  }, loading)

  function check() {
    return run(true, async signal => {
      const next = initialState(scope)
      setState(next)

      try {
        const data = await apiRequest(
          `/api/wildcard-dns/${encodeURIComponent(scope)}`,
          { signal, keepReport: true, errorMessage: 'Wildcard DNS lookup failed' }
        )
        signal.throwIfAborted()

        if (!data || data.scope !== scope ||
            !Object.hasOwn(WILDCARD_STATUSES, data.status) ||
            !Array.isArray(data.resolvers) ||
            data.resolvers.some(item => !Array.isArray(item.samples)) ||
            (data.signature !== null &&
              (!Array.isArray(data.signature?.ipv4) ||
               !Array.isArray(data.signature?.ipv6)))) {
          throw new Error('Backend returned an unexpected wildcard DNS result.')
        }
        setState({ ...next, report: data })
      } catch (err) {
        if (!signal.aborted) setState({ ...next, failure: err })
      }
    })
  }

  return { ...current, loading, error: current.failure ? current.failure.message || 'Wildcard DNS lookup failed.' : null, check }
}
