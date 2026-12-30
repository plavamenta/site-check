import { useState } from 'react'
import { useLocation } from 'react-router'
import { useAnalysisError } from './useAnalysisError'
import { useAnalysisRequest } from './useAnalysisRequest'
import { useReportHydration, useReportTarget } from './useReportTransfer'
import { targetRequest } from '../utils/reportTransfer'
import { apiRequest, ApiError } from '../api/client'
import { getInitialTargetURL } from '../utils/analysisTarget'

import { validateTargetURL } from '../utils/validateServerTarget'
export { validateTargetURL }

export function useServerSecurity(domain) {
  const { state } = useLocation()
  const [result, setResult] = useState(null)
  const { pending, run, cancel } = useAnalysisRequest(domain)
  const loading = Boolean(pending)
  const [error, setError, failure] = useAnalysisError()
  const [targetURL, setTargetURL] = useState(() => getInitialTargetURL(domain, state?.initialTargetURL))

  useReportTarget(domain, ['/api/server-side/headers/', '/api/server-side/cors/', '/api/server-side/cors-preflight/'], value => {
    if (value !== targetURL) { setTargetURL(value); setResult(null); setError(null) }
  }, loading)
  useReportHydration([targetRequest('/api/server-side/headers/', domain, targetURL)], ([data]) => { if (data?.requested_path && data?.requested_scheme) { setResult(data); setError(null) } }, loading)

  function checkSecurity(refresh = false) {
    return run(true, async signal => {
      setError(null)

      let target
      try {
        target = validateTargetURL(targetURL, domain)
      } catch (err) {
        setError(err)
        return
      }

      setResult(null)

      try {
        const params = new URLSearchParams({
          path: target.pathname || '/',
          scheme: target.protocol.slice(0, -1)
        })
        if (refresh) params.set('refresh', 'true')

        const data = await apiRequest(
          `/api/server-side/headers/${encodeURIComponent(domain)}?${params}`,
          { signal, keepReport: true, errorMessage: 'Server-side security check failed' }
        )
        signal.throwIfAborted()

        if (data.error && !data.api?.error) throw new Error(data.error)
        if (data.api?.error && !data.requested_path) {
          throw new ApiError(data.api.error.message, { apiStatus: data.api.status, code: data.api.error.code })
        }

        setResult(data)
      } catch (err) {
        if (!signal.aborted) setError(err)
      }
    })
  }

  function changeTarget(value) {
    cancel()
    setTargetURL(value)
    setResult(null)
    setError(null)
  }

  return { result, loading, error, failure, targetURL, setTargetURL: changeTarget, checkSecurity }
}
