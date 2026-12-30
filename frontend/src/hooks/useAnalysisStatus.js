import { createContext, useContext, useEffect } from 'react'
import { NetworkInventoryContext } from './useNetworkInventory'
import { useReportRun } from './useReportRun'
import { summaryChecks } from '../utils/investigationSummary'
import { webSectionStatus } from '../utils/webSectionStatus'
import { needsRetry, statusReason } from '../utils/retry'
import { reportStatus, reportTime, tabCoverage, summarizeChecks } from '../utils/analysisStatus'

export const AnalysisStatusActions = createContext(null)
export const AnalysisStatusData = createContext({})
export const AnalysisActivity = createContext([])

// A stable write-only context avoids rerendering every check when another
// panel reports progress. Unmounting a scoped workspace removes its entries.
export function useAnalysisCheck(tab, id, report, options = {}) {
  const register = useContext(AnalysisStatusActions)
  const status = options.status ?? reportStatus(report, options)
  const checkedAt = options.checkedAt ?? reportTime(report)
  const detail = options.detail ?? null
  const cached = options.cached ?? report?.api?.cached ?? report?.cached ?? null
  const target = options.target ?? report?.api?.target ?? null
  const reason = needsRetry(status) ? options.reason ?? statusReason(status, { report, error: options.failure || options.error }) : null
  const findingsJSON = JSON.stringify(options.findings || [])
  useEffect(() => {
    register?.(tab, id, { status, checkedAt, detail, findingsJSON, cached, target, reason })
  }, [register, tab, id, status, checkedAt, detail, findingsJSON, cached, target, reason])
  useEffect(() => () => register?.(tab, id, null), [register, tab, id])
}

export function useWebSectionCheck(tab, id, report, options = {}) {
  const section = report ? { status: webSectionStatus(tab, id, report) } : null
  const status = reportStatus(section, options)
  useAnalysisCheck(tab, id, report, { ...options, status, reason: statusReason(status, { report, error: options.failure || options.error }) })
}

export function useTabAnalysis(tab) {
  const checks = useAllAnalysisStatuses()
  const coverage = tabCoverage(tab, checks[tab])
  return { coverage, ...summarizeChecks(coverage) }
}

export function useAllAnalysisStatuses() {
  const live = useContext(AnalysisStatusData)
  const inventory = useContext(NetworkInventoryContext)
  const transfer = useReportRun()?.transfer
  return inventory ? summaryChecks(live, transfer?.report, inventory.targetHostname, inventory.scope) : live
}

// Stable JSON snapshots of overview metrics and findings, updated only when the
// observations change. The special entry is not a check or coverage denominator.
export function useOverviewEvidence(tab, evidence) {
  const register = useContext(AnalysisStatusActions)
  const json = JSON.stringify(evidence)
  useEffect(() => { register?.(tab, '_overview', { json }) }, [register, tab, json])
  useEffect(() => () => register?.(tab, '_overview', null), [register, tab])
}

export function useAnalysisActivity() {
  return useContext(AnalysisActivity)
}
