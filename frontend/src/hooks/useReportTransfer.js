import { useState } from 'react'
import { useReportRun } from './useReportRun'
import { transferredResponse } from '../utils/reportTransfer'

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
  if (!busy && (seen?.transfer !== transfer || seen?.signature !== signature)) {
    setSeen({ transfer, signature })
    if (values.some(Boolean)) apply(values)
  }
}

export function useReportTarget(domain, prefix, apply, busy = false, extra = {}) {
  const transfer = useReportRun()?.transfer
  const [seen, setSeen] = useState(null)
  if (!busy && seen !== transfer) {
    setSeen(transfer)
    if (transfer?.domain === domain && Object.keys(transfer.responses).some(path => path.startsWith(prefix + encodeURIComponent(domain) + '?') &&
      new URL(path, 'http://sitecheck.local').searchParams.get('path') === new URL(transfer.targetURL).pathname &&
      Object.entries(extra).every(([key,value]) => (new URL(path, 'http://sitecheck.local').searchParams.get(key) || 'false') === value))) apply(transfer.targetURL)
  }
}
