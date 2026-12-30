import { useState } from 'react'
import { useLocation } from 'react-router'
import { useReportHydration, useReportTarget } from './useReportTransfer'
import { targetRequest } from '../utils/reportTransfer'
import { apiRequest } from '../api/client'
import { getInitialTargetURL } from '../utils/analysisTarget'

import { validateTargetURL } from '../utils/validateServerTarget'
export { validateTargetURL }

export function useServerSecurity(domain) {
  const { state } = useLocation()
  const [result, setResult] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)
  const [targetURL, setTargetURL] = useState(() => getInitialTargetURL(domain, state?.initialTargetURL))

  useReportTarget(domain, '/api/server-side/headers/', setTargetURL, loading)
  useReportHydration([targetRequest('/api/server-side/headers/', domain, targetURL)], ([data]) => { if (data?.requested_path && data?.requested_scheme) { setResult(data); setError(null) } }, loading)

  async function checkSecurity(refresh = false) {
    if (loading) return

    setError(null)

    let target

    try {
      target = validateTargetURL(targetURL, domain)
    } catch (err) {
      setError(err.message)
      return
    }

    setLoading(true)
    setResult(null)

    try {
      const params = new URLSearchParams()
      params.set('path', target.pathname || '/')
      params.set('scheme', target.protocol.slice(0, -1))

      if (refresh) {
        params.set('refresh', 'true')
      }

      const data = await apiRequest(
        `/api/server-side/headers/${encodeURIComponent(domain)}?${params.toString()}`,
        { keepReport: true, errorMessage: 'Server-side security check failed' }
      )

      if (data.error) {
        throw new Error(data.error)
      }

      setResult(data)
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  function changeTarget(value) {
    setTargetURL(value)
    setResult(null)
    setError(null)
  }

  return { result, loading, error, targetURL, setTargetURL: changeTarget, checkSecurity }
}
