import { useEffect, useRef, useState } from 'react'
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
  return { scope, hostname, report: null, error: null, loading: false }
}

export function useDanglingDNS(domain) {
  const scope = normalize(domain)
  const [state, setState] = useState(() => initialState(scope))
  const requestRef = useRef(null)
  const current = state.scope === scope ? state : initialState(scope)

  useEffect(() => {
    return () => {
      const request = requestRef.current
      if (request?.scope === scope) {
        request.controller.abort()
        requestRef.current = null
      }
    }
  }, [scope])

  function changeHostname(value) {
    if (requestRef.current?.scope === scope) return
    setState(initialState(scope, value))
  }

  async function checkHostname(value = current.hostname) {
    if (requestRef.current?.scope === scope) return
    // An outstanding request must not publish results for another domain.
    requestRef.current?.controller.abort()
    requestRef.current = null

    const target = normalize(value)
    const next = initialState(scope, target)

    if (!scope || !target ||
        (target !== scope && !target.endsWith('.' + scope))) {
      setState({
        ...next,
        error: 'Enter the selected domain or one of its subdomains.'
      })
      return
    }

    const controller = new AbortController()
    const request = { scope, controller }
    requestRef.current = request
    setState({ ...next, loading: true })

    try {
      const query = new URLSearchParams({ hostname: target })
      const data = await apiRequest(
        `/api/dangling-dns/${encodeURIComponent(scope)}?${query}`,
        {
          signal: controller.signal,
          keepReport: true, errorMessage: 'DNS audit failed'
        }
      )

      if (
        !data || data.hostname !== target || data.domain !== scope ||
        !Object.hasOwn(STATUSES, data.status) ||
        !Array.isArray(data.cname_chain) ||
        !Array.isArray(data.resolvers) ||
        data.resolvers.some(item => !Array.isArray(item.chain))
      ) {
        throw new Error('Backend returned an unexpected DNS audit result.')
      }

      if (requestRef.current === request && !controller.signal.aborted) {
        setState({ ...next, report: data })
      }
    } catch (err) {
      if (requestRef.current === request && !controller.signal.aborted) {
        setState({ ...next, error: err.message || 'DNS audit failed.' })
      }
    } finally {
      if (requestRef.current === request) {
        requestRef.current = null
      }
    }
  }

  return { ...current, changeHostname, checkHostname }
}
