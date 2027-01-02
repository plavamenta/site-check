import { useState } from 'react'
import { useAnalysisRequest } from './useAnalysisRequest'
import { apiRequest } from '../api/client'

export const STATUSES = {
  potential_dangling: ['Potential dangling CNAME', 'dns-unknown'],
  target_exists: ['CNAME target exists in DNS', 'dns-resolved'],
  no_cname: ['No CNAME observed', 'dns-unverified'],
  hostname_not_found: ['Hostname not found', 'dns-unverified'],
  inconclusive: ['Lookup inconclusive', 'dns-unknown']
}


function normalize(value) {
  return String(value || '').trim().toLowerCase().replace(/\.$/, '')
}

function initialState(scope, hostname = scope) {
  return { scope, hostname, report: null, failure: null }
}

export function useDanglingDNS(domain) {
  const scope = normalize(domain)
  const [state, setState] = useState(() => initialState(scope))
  const { pending, run, cancel } = useAnalysisRequest(scope)
  const loading = Boolean(pending)
  const current = state.scope === scope ? state : initialState(scope)

  function changeHostname(value) {
    if (loading) return
    cancel()
    setState(initialState(scope, value))
  }

  function checkHostname(value = current.hostname) {
    return run(true, async signal => {
      const target = normalize(value)
      const next = initialState(scope, target)

      if (!scope || !target ||
          (target !== scope && !target.endsWith('.' + scope))) {
        setState({ ...next, failure: new Error('Enter the selected domain or one of its subdomains.') })
        return
      }
      setState(next)

      try {
        const query = new URLSearchParams({ hostname: target })
        const data = await apiRequest(
          `/api/dangling-dns/${encodeURIComponent(scope)}?${query}`,
          { signal, keepReport: true, errorMessage: 'DNS audit failed' }
        )
        signal.throwIfAborted()

        if (!data || data.hostname !== target || data.domain !== scope ||
            !Object.hasOwn(STATUSES, data.status) ||
            !Array.isArray(data.cname_chain) ||
            !Array.isArray(data.resolvers) ||
            data.resolvers.some(item => !Array.isArray(item.chain))) {
          throw new Error('Backend returned an unexpected DNS audit result.')
        }
        setState({ ...next, report: data })
      } catch (err) {
        if (!signal.aborted) setState({ ...next, failure: err })
      }
    })
  }

  return { ...current, loading, error: current.failure ? current.failure.message || 'DNS audit failed.' : null, changeHostname, checkHostname }
}
