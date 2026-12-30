import { useState } from 'react'
import { useReportRun } from './useReportRun'
import { transferredResponse, targetTransferResponses } from '../utils/reportTransfer'

export function useTransferredResponse(url) {
  return transferredResponse(useReportRun()?.transfer, url)
}

// Hydrate a panel's own state once per imported observation. A manual check
// after import remains authoritative until another report publishes evidence.
export function useReportHydration(urls, apply, busy = false) {
  const transfer = useReportRun()?.transfer
  const values = urls.map(url => transferredResponse(transfer, url))
  const signature = JSON.stringify(urls)
  const [seen, setSeen] = useState(null)
  if (!busy && (seen?.signature !== signature || values.some((value, index) => value !== seen?.values[index]))) {
    const changed = values.map((value, index) => seen?.signature !== signature || value !== seen?.values[index] ? value : null)
    setSeen({ signature, values })
    if (changed.some(Boolean)) apply(changed)
  }
}

export function useReportTarget(domain, prefix, apply, busy = false, extra = {}) {
  const transfer = useReportRun()?.transfer
  const [seen, setSeen] = useState(null)
  const values = targetTransferResponses(transfer, domain, prefix, extra)
  const target = values.some(Boolean) ? transfer.targetURL : null
  if (!busy && (seen?.target !== target || values.some((value, index) => value !== seen?.values[index]))) {
    setSeen({ target, values })
    if (target && values.some((value, index) => value && value !== seen?.values[index])) apply(target)
  }
}
