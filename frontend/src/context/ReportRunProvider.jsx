import { useCallback, useState } from 'react'
import { ReportRunContext } from '../hooks/useReportRun'
import { createReportRunGate } from '../utils/reportRunGate'

export default function ReportRunProvider({ children }) {
  const [gate] = useState(createReportRunGate)
  const [activeKind, setActiveKind] = useState(null)
  const [{ report, transfer }, setSnapshot] = useState({ report: null, transfer: null })

  const beginRun = useCallback(kind => {
    const run = gate.begin(kind)
    if (run) setActiveKind(kind)
    return run
  }, [gate])
  const finishRun = useCallback(run => {
    if (gate.finish(run)) setActiveKind(null)
  }, [gate])
  const publishRun = useCallback((run, report, transfer) => {
    if (!gate.current(run)) return false
    setSnapshot(previous => ({ report, transfer: transfer === undefined ? previous.transfer : transfer }))
    return true
  }, [gate])

  return <ReportRunContext.Provider value={{ report, transfer, activeKind, beginRun, finishRun, publishRun }}>{children}</ReportRunContext.Provider>
}
