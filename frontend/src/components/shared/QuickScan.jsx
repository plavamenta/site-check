import { useEffect, useRef, useState } from 'react'
import { useLocation } from 'react-router'
import { useReportRun } from '../../hooks/useReportRun'
import { useNetworkInventory } from '../../hooks/useNetworkInventory'
import { ALL_REPORT_ITEMS, QUICK_SCAN, reportContext, runReport } from '../../utils/reportPlan'
import { retryableRows } from '../../utils/reportRetry'
import { getInitialTargetURL } from '../../utils/analysisTarget'
import { countsLabel, countResults } from '../../utils/analysisStatus'
import { AnalysisLink } from './AnalysisStatus'

export default function QuickScan({ domain, scope }) {
  const { state } = useLocation()
  const inventory = useNetworkInventory()
  const { report, activeKind, beginRun, finishRun, publishRun } = useReportRun()
  const [progress, setProgress] = useState(null)
  const [confirming, setConfirming] = useState(false)
  const [message, setMessage] = useState('')
  const controller = useRef(null)
  useEffect(() => () => {
    const run = controller.current
    controller.current = null
    if (run) { run.controller.abort(); finishRun(run) }
  }, [finishRun])
  const items = ALL_REPORT_ITEMS.filter(item => QUICK_SCAN.includes(item.key))
  const running = progress !== null

  async function scan() {
    const current = beginRun('quick')
    if (!current) return
    setConfirming(false); setMessage(''); setProgress(0)
    controller.current = current
    const timer = setTimeout(() => current.controller.abort(), 120000)
    const finished = new Set()
    try {
      const context = reportContext(domain, scope, getInitialTargetURL(domain, state?.initialTargetURL), { verification: inventory.verification })
      let transfer = null
      const output = await runReport(items, context, { signal: current.controller.signal, onTransfer: value => { transfer = value }, onUpdate: (id, status) => {
        if (status === 'checking' || controller.current !== current) return
        finished.add(id)
        setProgress(finished.size)
      } })
      if (controller.current !== current) return
      const result = { ...output, quick_scan: true }
      publishRun(current, result, transfer && { ...transfer, report: result })
      setMessage((result.cancelled ? 'Quick scan cancelled' : 'Quick scan finished') + ' · ' + countsLabel(countResults(result.results)) + (retryableRows(result).length ? ' · retry the rest from the report' : ''))
    } catch (error) {
      if (controller.current === current) setMessage(error.message)
    } finally {
      clearTimeout(timer)
      if (controller.current === current) { controller.current = null; finishRun(current); setProgress(null) }
    }
  }

  return <div className="quick-scan">
    {running ? <>
      <span role="status">Quick scan running · {progress} of {items.length} checks finished</span>
      <button type="button" onClick={() => controller.current?.controller.abort()}>Cancel</button>
    </> : confirming ? <>
      <span>A generated report is open. Quick scan will replace it.</span>
      <button type="button" className="quick-scan-start" disabled={!!activeKind} onClick={scan}>Replace report and scan</button>
      <button type="button" onClick={() => setConfirming(false)}>Keep report</button>
    </> : <>
      <button type="button" className="quick-scan-start" disabled={!!activeKind} onClick={() => report && !report.quick_scan ? setConfirming(true) : scan()}>Quick scan</button>
      <span className="data-source">Registration, TLS, DNS security, server headers and static page checks. Contacts the target and domain data sources; nothing is sent to reputation services.</span>
    </>}
    {!running && message && <p role="status">{message}{report && <> · <AnalysisLink domain={domain} tab="report">Open report</AnalysisLink></>}</p>}
  </div>
}
