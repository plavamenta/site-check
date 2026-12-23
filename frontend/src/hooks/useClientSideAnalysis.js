import { useEffect, useRef, useState } from 'react'
import { apiRequest } from '../api/client'

export function normalizeClientHostname(value) {
  if (typeof value !== 'string' || !value.trim()) return ''
  try {
    const input = value.trim()
    const hasScheme = /^[a-z][a-z\d+.-]*:\/\//i.test(input)
    const parsed = new URL(hasScheme ? input : 'https://' + input)
    if (!['http:', 'https:'].includes(parsed.protocol) ||
        parsed.username || parsed.password || !parsed.hostname.includes('.')) {
      return ''
    }
    return parsed.hostname.toLowerCase().replace(/\.$/, '')
  } catch {
    return ''
  }
}

function isValidReport(data, hostname) {
  return !!data &&
    data.hostname === hostname &&
    ['ok', 'partial'].includes(data.status) &&
    Array.isArray(data.scripts) &&
    Array.isArray(data.external_hosts) &&
    Array.isArray(data.mixed_content) &&
    Array.isArray(data.forms) &&
    Array.isArray(data.event_handlers) &&
    Array.isArray(data.meta_refresh) &&
    (
      (data.status === 'partial' && data.summary === null) ||
      (data.summary &&
        typeof data.summary === 'object' &&
        !Array.isArray(data.summary))
    )
}

export function useClientSideAnalysis(domain) {
  const [report, setReport] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)
  const requestRef = useRef(null)

  useEffect(() => {
    return () => requestRef.current?.abort()
  }, [])

  async function analyzePage() {
    if (requestRef.current || !domain) return

    const hostname = normalizeClientHostname(domain)
    if (!hostname) {
      setError('Invalid hostname.')
      return
    }
    const controller = new AbortController()
    requestRef.current = controller

    setLoading(true)
    setError(null)
    setReport(null)

    try {
      const data = await apiRequest(
        `/api/client-side/${encodeURIComponent(hostname)}`,
        {
          signal: controller.signal,
          errorMessage: 'Client-side analysis failed'
        }
      )

      if (!isValidReport(data, hostname)) {
        throw new Error('Backend returned an unexpected analysis result.')
      }

      if (!controller.signal.aborted) {
        setReport(data)
      }
    } catch (err) {
      if (!controller.signal.aborted) {
        setError(err.message || 'Client-side analysis failed.')
      }
    } finally {
      if (requestRef.current === controller) {
        requestRef.current = null
      }

      if (!controller.signal.aborted) {
        setLoading(false)
      }
    }
  }

  return { report, loading, error, analyzePage }
}
