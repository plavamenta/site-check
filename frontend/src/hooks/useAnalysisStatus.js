import { createContext, useContext, useEffect } from 'react'
import { reportStatus, reportTime, tabCoverage, summarizeChecks } from '../utils/analysisStatus'

export const AnalysisStatusActions = createContext(null)
export const AnalysisStatusData = createContext({})

// A stable write-only context avoids rerendering every check when another
// panel reports progress. Unmounting a scoped workspace removes its entries.
export function useAnalysisCheck(tab, id, report, options = {}) {
  const register = useContext(AnalysisStatusActions)
  const status = options.status ?? reportStatus(report, options)
  const checkedAt = options.checkedAt ?? reportTime(report)
  const detail = options.detail ?? null
  const findingsJSON = JSON.stringify(options.findings || [])
  useEffect(() => {
    register?.(tab, id, { status, checkedAt, detail, findingsJSON })
  }, [register, tab, id, status, checkedAt, detail, findingsJSON])
  useEffect(() => () => register?.(tab, id, null), [register, tab, id])
}

export function useTabAnalysis(tab) {
  const checks = useContext(AnalysisStatusData)
  const coverage = tabCoverage(tab, checks[tab])
  return { coverage, ...summarizeChecks(coverage) }
}

export function useAllAnalysisStatuses() {
  return useContext(AnalysisStatusData)
}
