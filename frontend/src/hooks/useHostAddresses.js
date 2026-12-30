import { useEffect, useRef, useState } from 'react'
import { apiRequest } from '../api/client'

// Public addresses of the hosts whose IP checks are selected, so the user can
// pick one. The report requests the same lookup and reuses a recent answer.
export function useHostAddresses(hosts) {
  const [entries, setEntries] = useState({})
  const requested = useRef(new Set())
  const key = hosts.join(' ')
  useEffect(() => {
    for (const host of key.split(' ').filter(Boolean)) {
      // A retried host has no entry and is no longer marked as requested.
      if (requested.current.has(host)) continue
      requested.current.add(host)
      apiRequest('/api/discovery/' + encodeURIComponent(host), { errorMessage: 'Address lookup failed' })
        .then(data => setEntries(previous => ({ ...previous, [host]: { list: Array.isArray(data.public_addresses) ? data.public_addresses : [] } })))
        .catch(error => setEntries(previous => ({ ...previous, [host]: { error: error.message } })))
    }
  }, [key, entries])
  function reload(host) {
    requested.current.delete(host)
    setEntries(previous => { const next = { ...previous }; delete next[host]; return next })
  }
  return { entries, reload }
}
