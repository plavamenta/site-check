import { useAnalysisError } from './useAnalysisError'
import { useEffect, useRef, useState } from 'react'
import { useReportHydration } from './useReportTransfer'
import { apiRequest, ApiError } from '../api/client'

export function useDomainHistory(domain, endpoint, listField) {
  const [report, setReport] = useState(null)
  const [error, setError, failure] = useAnalysisError()
  const [pending, setPending] = useState(false)
  const [receivedAt, setReceivedAt] = useState(null)
  const requestRef = useRef(null)
  useReportHydration(['/api/domain/' + encodeURIComponent(domain) + '/' + endpoint], ([data]) => {
    if (data?.domain === domain && Array.isArray(data[listField])) { setReport(data); setError(null); setReceivedAt(Date.parse(data.api.checked_at)) }
  }, pending)

  useEffect(() => () => {
    requestRef.current?.abort()
    requestRef.current = null
  }, [domain, endpoint])

  async function lookup(refresh = false) {
    if (requestRef.current) return
    const controller = new AbortController()
    requestRef.current = controller
    setPending(true)
    setError(null)
    setReport(null)

    try {
      const data = await apiRequest(
        `/api/domain/${encodeURIComponent(domain)}/${endpoint}${refresh ? '?refresh=true' : ''}`,
        { signal: controller.signal, keepReport: true, errorMessage: 'History lookup failed' }
      )
      if (data.domain !== domain || data.api.target !== domain || !Array.isArray(data[listField])) {
        if (data.api?.error) throw new ApiError(data.api.error.message, { code: data.api.error.code, apiStatus: data.api.status })
        throw new Error('Unexpected history response.')
      }
      if (!controller.signal.aborted) {
        setReport(data)
        setReceivedAt(Date.now())
      }
    } catch (err) {
      if (!controller.signal.aborted) setError(err)
    } finally {
      if (requestRef.current === controller) {
        requestRef.current = null
        setPending(false)
      }
    }
  }

  return { report, error, failure, pending, receivedAt, lookup }
}
