import { useAnalysisError } from './useAnalysisError'
import { useEffect, useRef, useState } from 'react'
import { useLocation } from 'react-router'
import { useReportHydration, useReportTarget } from './useReportTransfer'
import { targetRequest } from '../utils/reportTransfer'
import { apiRequest, ApiError } from '../api/client'
import { getInitialTargetURL } from '../utils/analysisTarget'
import { validateClientTarget } from './useClientSideAnalysis'

export function useScriptInventory(domain) {
  const { state } = useLocation()
  const [targetURL, setTargetURL] = useState(() => getInitialTargetURL(domain, state?.initialTargetURL))
  const [includeThirdParty, setThirdParty] = useState(false)
  const [report, setReport] = useState(null)
  const [error, setError, failure] = useAnalysisError()
  const [loading, setLoading] = useState(false)
  const active = useRef(null)
  const [scheme, setScheme] = useState(() => targetURL.startsWith('http://') ? 'http' : 'https')

  useReportTarget(domain, '/api/threat-hunting/scripts/', value => {
    if (targetURL !== value || includeThirdParty) { setTargetURL(value); setThirdParty(false); setReport(null); setError(null) }
    setScheme(value.startsWith('http://') ? 'http' : 'https')
  }, loading, { include_third_party: 'false' })
  useReportHydration([targetRequest('/api/threat-hunting/scripts/', domain, targetURL, { include_third_party: String(includeThirdParty) })], ([data]) => { if (data?.hostname === domain && data.target_url === targetURL && data.include_third_party === includeThirdParty && Array.isArray(data.scripts)) { setReport(data); setError(null) } }, loading)

  useEffect(() => () => active.current?.abort(), [])

  function clear() {
    setReport(null)
    setError(null)
  }

  function changeTarget(value) {
    if (/^https?:\/\//i.test(value.trim())) {
      setScheme(value.trim().toLowerCase().startsWith('http://') ? 'http' : 'https')
    }
    setTargetURL(value)
    clear()
  }

  function changeThirdParty(value) {
    setThirdParty(value)
    clear()
  }

  async function collect(refresh = false) {
    if (active.current) return
    let target
    try {
      target = validateClientTarget(targetURL, domain, scheme)
    } catch (err) {
      setError(err)
      return
    }
    setScheme(target.scheme)
    setTargetURL(target.url)
    const controller = new AbortController()
    active.current = controller
    clear()
    setLoading(true)
    try {
      const params = new URLSearchParams({
        path: target.path, scheme: target.scheme,
        include_third_party: String(includeThirdParty), refresh: String(refresh === true)
      })
      const data = await apiRequest('/api/threat-hunting/scripts/' + encodeURIComponent(domain) + '?' + params, {
        signal: controller.signal, cache: 'no-store', keepReport: true,
        errorMessage: 'Script collection failed'
      })
      if (data.hostname !== domain || data.target_url !== target.url ||
          data.include_third_party !== includeThirdParty || !Array.isArray(data.scripts)) {
        if (data.api?.error) throw new ApiError(data.api.error.message, { code: data.api.error.code, apiStatus: data.api.status })
        throw new Error('Backend returned an unexpected script inventory.')
      }
      if (!controller.signal.aborted) setReport(data)
    } catch (err) {
      if (!controller.signal.aborted) setError(err)
    } finally {
      if (active.current === controller) active.current = null
      if (!controller.signal.aborted) setLoading(false)
    }
  }

  return { targetURL, changeTarget, includeThirdParty, changeThirdParty, report, error, failure, loading, collect }
}
