import { useState } from 'react'
import { useReportRun } from './useReportRun'
import { transferredResponse, targetTransferResponses } from '../utils/reportTransfer'
import { changedTransferObservations } from '../utils/transferObservations'
import { canImportObservation } from '../utils/analysisRequestIdentity'

export function useTransferredResponse(url) {
  const raw = transferredResponse(useReportRun()?.transfer, url)
  const [seen, setSeen] = useState(null)
  if (seen?.raw !== raw || seen?.url !== url) {
    const accepted = canImportObservation(raw) ? raw : null
    setSeen({ raw, url, accepted })
    return accepted
  }
  return seen.accepted
}

// Update the panel before commit, once for each imported observation. While
// a manual check is running, defer hydration; that check can then settle.
function useChangedObservations(identity, values, busy, apply) {
  const [seen, setSeen] = useState(null)
  if (busy) return
  const next = changedTransferObservations(seen, identity, values)
  if (!next) return
  setSeen(next.seen)
  // A transfer that arrived during a manual request can become outdated
  // before the panel is idle enough to consume it.
  const eligible = rows => rows.map(raw => canImportObservation(raw) ? raw : null)
  apply({ ...next, changed: eligible(next.changed), hydration: eligible(next.hydration) })
}

export function useReportHydration(urls, apply, busy = false) {
  const transfer = useReportRun()?.transfer
  const values = urls.map(url => transferredResponse(transfer, url))
  useChangedObservations(JSON.stringify(urls), values, busy, ({ hydration }) => {
    if (hydration.some(Boolean)) apply(hydration)
  })
}

export function useReportTarget(domain, prefix, apply, busy = false, extra = {}) {
  const transfer = useReportRun()?.transfer
  const values = targetTransferResponses(transfer, domain, prefix, extra)
  const target = values.some(Boolean) ? transfer.targetURL : null
  useChangedObservations(target, values, busy, ({ changed }) => {
    if (target && changed.some(Boolean)) apply(target)
  })
}
