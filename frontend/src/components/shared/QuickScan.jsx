import { useEffect, useRef, useState } from 'react'
import { useLocation } from 'react-router'
import { useReportRun } from '../../hooks/useReportRun'
import { useNetworkInventory } from '../../hooks/useNetworkInventory'
import { ALL_REPORT_ITEMS, QUICK_SCAN, reportContext, runReport } from '../../utils/reportPlan'
import { retryableRows } from '../../utils/reportRetry'
import { getInitialTargetURL } from '../../utils/analysisTarget'
import { AnalysisLink } from './AnalysisStatus'

export default function QuickScan({ domain, scope }) {
  const { state } = useLocation()
  const inventory = useNetworkInventory()
  const { report, setReport, setTransfer } = useReportRun()
  const [progress, setProgress] = useState(null)
  const [confirming, setConfirming] = useState(false)
  const [message, setMessage] = useState('')
  const controller = useRef(null)
  useEffect(() => () => controller.current?.abort(), [])
  const items = ALL_REPORT_ITEMS.filter(item => QUICK_SCAN.includes(item.key))
  const running = progress !== null

  async function scan() {
    setConfirming(false); setMessage(''); setProgress(0)
    const current = new AbortController()
    controller.current = current
    const timer = setTimeout(() => current.abort(), 120000)
    const finished = new Set()
    try {
      const context = reportContext(domain, scope, getInitialTargetURL(domain, state?.initialTargetURL), { verification: inventory.verification })
      let transfer = null
      const output = await runReport(items, context, { signal: current.signal, onTransfer: value => { transfer = value }, onUpdate: (id, status) => {
        if (status === 'checking' || controller.current !== current) return
        finished.add(id)
        setProgress(finished.size)
      } })
      if (controller.current !== current) return
      const result = { ...output, quick_scan: true }
      setReport(result)
      setTransfer(transfer && { ...transfer, report: result })
      const completed = result.results.filter(row => ['ok', 'no_data'].includes(row.status)).length
      setMessage((result.cancelled ? 'Quick scan cancelled' : 'Quick scan finished') + ' · ' + completed + ' of ' + result.results.length + ' checks completed' + (retryableRows(result).length ? ' · retry the rest from the report' : ''))
    } catch (error) {
      if (controller.current === current) setMessage(error.message)
    } finally {
      clearTimeout(timer)
      if (controller.current === current) { controller.current = null; setProgress(null) }
    }
  }

  return <div className="quick-scan">
    {running ? <>
      <span role="status">Quick scan running · {progress} of {items.length} checks finished</span>
      <button type="button" onClick={() => controller.current?.abort()}>Cancel</button>
    </> : confirming ? <>
      <span>A generated report is open. Quick scan will replace it.</span>
      <button type="button" className="quick-scan-start" onClick={scan}>Replace report and scan</button>
      <button type="button" onClick={() => setConfirming(false)}>Keep report</button>
    </> : <>
      <button type="button" className="quick-scan-start" onClick={() => report && !report.quick_scan ? setConfirming(true) : scan()}>Quick scan</button>
      <span className="data-source">Registration, TLS, DNS security, server headers and static page checks. Contacts the target and domain data sources; nothing is sent to reputation services.</span>
    </>}
    {!running && message && <p role="status">{message}{report && <> · <AnalysisLink domain={domain} tab="report">Open report</AnalysisLink></>}</p>}
  </div>
}
