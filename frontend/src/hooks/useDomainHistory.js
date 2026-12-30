import { useState } from 'react'
import { useAnalysisError } from './useAnalysisError'
import { useAnalysisRequest } from './useAnalysisRequest'
import { useReportHydration } from './useReportTransfer'
import { apiRequest, ApiError } from '../api/client'

export function useDomainHistory(domain, endpoint, listField) {
  const [report, setReport] = useState(null)
  const [error, setError, failure] = useAnalysisError()
  const { pending: requestPending, run } = useAnalysisRequest(domain + ':' + endpoint)
  const pending = Boolean(requestPending)
  const [receivedAt, setReceivedAt] = useState(null)
  useReportHydration(['/api/domain/' + encodeURIComponent(domain) + '/' + endpoint], ([data]) => {
    if (data?.domain === domain && Array.isArray(data[listField])) { setReport(data); setError(null); setReceivedAt(Date.parse(data.api.checked_at)) }
  }, pending)

  function lookup(refresh = false) {
    return run(true, async signal => {
      setError(null)
      setReport(null)

      try {
        const data = await apiRequest(
          `/api/domain/${encodeURIComponent(domain)}/${endpoint}${refresh ? '?refresh=true' : ''}`,
          { signal, keepReport: true, errorMessage: 'History lookup failed' }
        )
        signal.throwIfAborted()
        if (data.domain !== domain || data.api.target !== domain || !Array.isArray(data[listField])) {
          if (data.api?.error) throw new ApiError(data.api.error.message, { code: data.api.error.code, apiStatus: data.api.status })
          throw new Error('Unexpected history response.')
        }
        setReport(data)
        setReceivedAt(Date.now())
      } catch (err) {
        if (!signal.aborted) setError(err)
      }
    })
  }

  return { report, error, failure, pending, receivedAt, lookup }
}
