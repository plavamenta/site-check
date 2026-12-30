import { useState } from 'react'
import { useLocation } from 'react-router'
import { useReportHydration, useReportTarget } from './useReportTransfer'
import { targetRequest } from '../utils/reportTransfer'
import { apiRequest } from '../api/client'
import { getInitialTargetURL } from '../utils/analysisTarget'

export function validateTargetURL(value, domain) {
  let parsed

  try {
    parsed = new URL(value.trim())
  } catch {
    throw new Error('Enter a valid HTTP or HTTPS URL')
  }

  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new Error('Only HTTP and HTTPS URLs are supported')
  }

  if (parsed.hostname.toLowerCase() !== domain.toLowerCase()) {
    throw new Error('The URL must belong to the selected hostname')
  }

  if (
    parsed.username ||
    parsed.password ||
    parsed.search ||
    parsed.hash ||
    parsed.port
  ) {
    throw new Error(
      'Credentials, query parameters, fragments and non-standard ports are not supported in the initial URL'
    )
  }

  return parsed
}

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
