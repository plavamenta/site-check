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

  const ensureLoaded = useCallback(() => {
    setRequested(true)
  }, [])

  useEffect(() => {
    if (!requested || !domain || imported) return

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
        }
      } catch (err) {
        if (!controller.signal.aborted && err.name !== 'AbortError') {
          setResult({ domain, error: err.message })
        }
      }
    }

    fetchDomainInfo()

    return () => controller.abort()
  }, [domain, requested, imported])

  const current = imported ? { domain, data: imported } : result?.domain === domain ? result : null

  return (
    <DomainInfoContext.Provider
      value={{
        data: current?.data,
        loading: !current,
        error: current?.error,
        ensureLoaded
      }}
    >
      {children}
    </DomainInfoContext.Provider>
  )
}
