import { useEffect, useRef, useState } from 'react'
import { getDiscovery } from '../api/discovery'

// Public addresses of the hosts whose IP checks are selected, so the user can
// pick one. Requests share the investigation's DNS lookup and reuse policy.
export function useHostAddresses(hosts) {
  const [entries, setEntries] = useState({})
  const pending = useRef(new Map())
  const refreshRequested = useRef(new Set())
  const key = hosts.join(' ')

  useEffect(() => {
    const selected = new Set(key.split(' ').filter(Boolean))
    for (const [host, controller] of pending.current) {
      if (!selected.has(host)) {
        pending.current.delete(host)
        controller.abort()
      }
    }
    for (const host of selected) {
      if (Object.hasOwn(entries, host) || pending.current.has(host)) continue
      const controller = new AbortController()
      pending.current.set(host, controller)
      const refresh = refreshRequested.current.delete(host)
      const current = () => pending.current.get(host) === controller && !controller.signal.aborted
      getDiscovery(host, { signal: controller.signal, refresh })
        .then(data => {
          if (current()) setEntries(previous => ({ ...previous, [host]: { list: data.public_addresses || [] } }))
        })
        .catch(error => {
          if (current()) setEntries(previous => ({ ...previous, [host]: { error: error.message } }))
        })
        .finally(() => {
          if (pending.current.get(host) === controller) pending.current.delete(host)
        })
    }
  }, [key, entries])

  useEffect(() => {
    const requests = pending.current
    return () => {
      for (const controller of requests.values()) controller.abort()
      requests.clear()
    }
  }, [])

  function reload(host) {
    const controller = pending.current.get(host)
    pending.current.delete(host)
    controller?.abort()
    refreshRequested.current.add(host)
    setEntries(previous => { const next = { ...previous }; delete next[host]; return next })
  }
  return { entries, reload }
}
