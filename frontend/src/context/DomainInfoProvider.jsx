import { useCallback, useEffect, useState } from 'react'
import { useTransferredResponse } from '../hooks/useReportTransfer'
import { apiRequest } from '../api/client'
import { DomainInfoContext } from '../hooks/useDomainInfo'

// This provider is keyed by domain in Dashboard, so each analysis owns
// a single snapshot shared by Domain Intelligence and Network Intelligence.
export default function DomainInfoProvider({ domain, children }) {
  const imported = useTransferredResponse('/api/domain/' + encodeURIComponent(domain))
  const [requested, setRequested] = useState(false)
  const [result, setResult] = useState(null)
  // `replaces` is the report response that was current when retry was pressed;
  // a later report takes precedence over the retried lookup again.
  const [attempt, setAttempt] = useState({ count: 0, replaces: null })
  const [finished, setFinished] = useState(0)

  const ensureLoaded = useCallback(() => {
    setRequested(true)
  }, [])
  const retry = useCallback(() => {
    setRequested(true)
    setAttempt(previous => ({ count: previous.count + 1, replaces: imported }))
  }, [imported])
  const fromReport = imported && imported !== attempt.replaces

  useEffect(() => {
    if (!requested || !domain || fromReport) return

    const controller = new AbortController()

    async function fetchDomainInfo() {
      try {
        const data = await apiRequest(
          `/api/domain/${encodeURIComponent(domain)}`,
          {
            signal: controller.signal,
            errorMessage: 'Domain lookup failed'
          }
        )

        if (!controller.signal.aborted) {
          setResult({ domain, data })
          setFinished(attempt.count)
        }
      } catch (err) {
        if (!controller.signal.aborted && err.name !== 'AbortError') {
          // A failed retry keeps whatever was already observed.
          setResult(previous => ({ domain, data: attempt.replaces || (previous?.domain === domain ? previous.data : undefined), error: err.message, failure: err }))
          setFinished(attempt.count)
        }
      }
    }

    fetchDomainInfo()

    return () => controller.abort()
  }, [domain, requested, fromReport, attempt])

  const current = fromReport ? { domain, data: imported } : result?.domain === domain ? result : null
  const retrying = !fromReport && attempt.count > finished

  return (
    <DomainInfoContext.Provider
      value={{
        data: current?.data ?? (retrying ? attempt.replaces ?? undefined : undefined),
        loading: !current || retrying,
        error: retrying ? undefined : current?.error,
        failure: retrying ? undefined : current?.failure,
        ensureLoaded,
        retry
      }}
    >
      {children}
    </DomainInfoContext.Provider>
  )
}
