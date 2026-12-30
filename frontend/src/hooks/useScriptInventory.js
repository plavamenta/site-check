import { useState } from 'react'
import { useLocation } from 'react-router'
import { useAnalysisError } from './useAnalysisError'
import { useAnalysisRequest } from './useAnalysisRequest'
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
  const { pending, run, cancel } = useAnalysisRequest(domain)
  const loading = Boolean(pending)
  const [scheme, setScheme] = useState(() => targetURL.startsWith('http://') ? 'http' : 'https')

  useReportTarget(domain, '/api/threat-hunting/scripts/', value => {
    if (targetURL !== value || includeThirdParty) { setTargetURL(value); setThirdParty(false); setReport(null); setError(null) }
    setScheme(value.startsWith('http://') ? 'http' : 'https')
  }, loading, { include_third_party: 'false' })
  useReportHydration([targetRequest('/api/threat-hunting/scripts/', domain, targetURL, { include_third_party: String(includeThirdParty) })], ([data]) => { if (data?.hostname === domain && data.target_url === targetURL && data.include_third_party === includeThirdParty && Array.isArray(data.scripts)) { setReport(data); setError(null) } }, loading)

  function clear() {
    setReport(null)
    setError(null)
  }

  function changeTarget(value) {
    cancel()
    if (/^https?:\/\//i.test(value.trim())) {
      setScheme(value.trim().toLowerCase().startsWith('http://') ? 'http' : 'https')
    }
    setTargetURL(value)
    clear()
  }

  function changeThirdParty(value) {
    cancel()
    setThirdParty(value)
    clear()
  }

  function collect(refresh = false) {
    return run(true, async signal => {
      let target
      try {
        target = validateClientTarget(targetURL, domain, scheme)
      } catch (err) {
        setError(err)
        return
      }
      setScheme(target.scheme)
      setTargetURL(target.url)
      clear()

      try {
        const params = new URLSearchParams({
          path: target.path, scheme: target.scheme,
          include_third_party: String(includeThirdParty), refresh: String(refresh === true)
        })
        const data = await apiRequest('/api/threat-hunting/scripts/' + encodeURIComponent(domain) + '?' + params, {
          signal, cache: 'no-store', keepReport: true, errorMessage: 'Script collection failed'
        })
        signal.throwIfAborted()
        if (data.hostname !== domain || data.target_url !== target.url ||
            data.include_third_party !== includeThirdParty || !Array.isArray(data.scripts)) {
          if (data.api?.error) throw new ApiError(data.api.error.message, { code: data.api.error.code, apiStatus: data.api.status })
          throw new Error('Backend returned an unexpected script inventory.')
        }
        setReport(data)
      } catch (err) {
        if (!signal.aborted) setError(err)
      }
    })
  }

  return { targetURL, changeTarget, includeThirdParty, changeThirdParty, report, error, failure, loading, collect }
}
