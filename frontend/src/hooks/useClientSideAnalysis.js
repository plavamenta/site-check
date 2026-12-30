import { useAnalysisError } from './useAnalysisError'
import { useEffect, useRef, useState } from 'react'
import { useLocation } from 'react-router'
import { useReportHydration, useReportTarget } from './useReportTransfer'
import { targetRequest } from '../utils/reportTransfer'
import { apiRequest, ApiError } from '../api/client'
import { getInitialTargetURL } from '../utils/analysisTarget'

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

export function validateClientTarget(value, domain, defaultScheme = 'https') {
  const input = value.trim()
  if (!input || input.includes('?') || input.includes('#') ||
      input.includes('\\') || Array.from(input).some(char =>
        char.charCodeAt(0) <= 32 || char.charCodeAt(0) === 127)) {
    throw new Error('Enter an HTTP(S) URL without query parameters or fragments.')
  }

  let target
  try {
    const hasScheme = /^[a-z][a-z\d+.-]*:\/\//i.test(input)
    if (input.startsWith('//')) throw new Error('Invalid URL')
    const protocol = defaultScheme === 'http' ? 'http' : 'https'
    target = new URL(input.startsWith('/') ? `${protocol}://${domain}${input}`
      : hasScheme ? input : protocol + '://' + input)
  } catch {
    throw new Error('Enter a valid HTTP or HTTPS URL.')
  }

  if (!['http:', 'https:'].includes(target.protocol)) {
    throw new Error('Only HTTP and HTTPS URLs are supported.')
  }

  if (target.hostname !== domain) {
    throw new Error('The URL must belong to the selected hostname.')
  }

  if (target.username || target.password || target.port ||
      target.search || target.hash) {
    throw new Error('Credentials, query parameters, fragments and non-standard ports are not supported.')
  }

  const path = target.pathname || '/'
  if (path.length > 2048 || path.startsWith('//') ||
      /%(?![0-9a-fA-F]{2})/.test(path)) {
    throw new Error('Invalid or unsupported URL path.')
  }

  return {
    url: target.origin + path,
    path,
    scheme: target.protocol.slice(0, -1)
  }
}

function isValidReport(data, hostname, target) {
  return !!data &&
    data.hostname === hostname &&
    data.target_url === target &&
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
  const { state } = useLocation()
  const [targetURL, setTargetURL] = useState(() => getInitialTargetURL(domain, state?.initialTargetURL))
  const [report, setReport] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError, failure] = useAnalysisError()
  const requestRef = useRef(null)
  const [selectedScheme, setSelectedScheme] = useState(() => targetURL.startsWith('http://') ? 'http' : 'https')

  useReportTarget(domain, ['/api/client-side/', '/api/client-side/resources/'], value => {
    if (value !== targetURL) {
      setSelectedScheme(value.startsWith('http://') ? 'http' : 'https')
      setTargetURL(value); setReport(null); setError(null)
    }
  }, loading)
  useReportHydration([targetRequest('/api/client-side/', domain, targetURL)], ([data]) => { if (isValidReport(data, domain, targetURL)) { setReport(data); setError(null) } }, loading)

  useEffect(() => {
    return () => requestRef.current?.abort()
  }, [])

  function changeTarget(value) {
    if (/^https?:\/\//i.test(value.trim())) {
      setSelectedScheme(value.trim().toLowerCase().startsWith('http://') ? 'http' : 'https')
    }
    setTargetURL(value)
    setReport(null)
    setError(null)
  }

  async function analyzePage(refresh = false) {
    if (requestRef.current || !domain) return

    const hostname = normalizeClientHostname(domain)
    if (!hostname) {
      setError('Invalid hostname.')
      return
    }
    let target
    try {
      target = validateClientTarget(targetURL, hostname, selectedScheme)
    } catch (err) {
      setError(err)
      return
    }

    setSelectedScheme(target.scheme)
    setTargetURL(target.url)
    const controller = new AbortController()
    requestRef.current = controller

    setLoading(true)
    setError(null)
    setReport(null)

    try {
      const params = new URLSearchParams({
        path: target.path,
        scheme: target.scheme
      })
      if (refresh) params.set('refresh', 'true')

      const data = await apiRequest(
        `/api/client-side/${encodeURIComponent(hostname)}?${params}`,
        {
          signal: controller.signal,
          cache: 'no-store',
          keepReport: true, errorMessage: 'Client-side analysis failed'
        }
      )

      if (!isValidReport(data, hostname, target.url)) {
        if (data.api?.error) throw new ApiError(data.api.error.message, { code: data.api.error.code, apiStatus: data.api.status })
        throw new Error('Backend returned an unexpected analysis result.')
      }

      if (!controller.signal.aborted) {
        setReport(data)
      }
    } catch (err) {
      if (!controller.signal.aborted) {
        setError(err)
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

  return { report, loading, error, failure, targetURL, changeTarget, analyzePage }
}
