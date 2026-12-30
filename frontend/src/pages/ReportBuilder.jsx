import { useEffect, useMemo, useRef, useState } from 'react'
import { useLocation, useParams } from 'react-router'
import { useNetworkInventory } from '../hooks/useNetworkInventory'
import { useInvestigation } from '../hooks/useInvestigation'
import { useReportRun } from '../hooks/useReportRun'
import RetryList from '../components/shared/RetryList'
import { retryableRows, retryPlan, mergeRetry, mergeTransfer } from '../utils/reportRetry'
import { statusReason } from '../utils/retry'
import { ALL_REPORT_ITEMS, REPORT_GROUPS, TEMPLATES, SUBDOMAIN_LIMITS, DNS_CHECK_LIMITS, reportContext, reuseEstimate, runReport } from '../utils/reportPlan'
import { getInitialTargetURL, omittedURLNotice } from '../utils/analysisTarget'
import { TAB_ACCENTS } from '../utils/overviewAccents'
import { reportStatus } from '../utils/analysisStatus'
import { downloadReport, printReport, reportFindings, evidenceEntries, emptyEvidence, missingEvidenceLabel, hostRows, reportEvidenceEntries } from '../utils/reportExport'
import { collectedSnapshot, buildCollectedReport } from '../utils/collectedEvidence'
import { formatDateTime } from '../utils/formatters'
import WorkspaceWindow from '../components/shared/WorkspaceWindow'
import StatusMark from '../components/shared/StatusMark'

function ReportStatus({ row }) {
  return row.status === 'cancelled' ? <span className="data-source">Cancelled</span>
    : <StatusMark status={row.status === 'checking' ? 'checking' : reportStatus({ status: row.status })} cached={row.cached} />
}
function EvidenceValue({ value }) {
  if (emptyEvidence(value)) return <span className="data-source">No data</span>
  if (typeof value !== 'object') return String(value)
  if (Array.isArray(value)) return value.every(v => v == null || typeof v !== 'object')
    ? <ul>{value.map((v, i) => <li key={i}><EvidenceValue value={v}/></li>)}</ul>
    : <div>{value.map((v, i) => <div className="report-evidence-record" key={i}><small className="data-source">Observation {i + 1}</small><EvidenceValue value={v}/></div>)}</div>
  return <dl>{evidenceEntries(value).map(([label, v]) => <div key={label}><dt>{label}</dt><dd><EvidenceValue value={v}/></dd></div>)}</dl>
}
function ReportPreview({ report, onRetry, busy }) {
  const findings = reportFindings(report)
  const { hash } = useLocation()
  const [expanded, setExpanded] = useState(null)
  const visible = expanded ?? (hash.startsWith('#report-') && hash !== '#report-preview')
  const [printError, setPrintError] = useState('')
  function print() {
    setPrintError('')
    try { printReport(report) } catch (error) { setPrintError(error.message) }
  }
  return <section className="panel report-preview" id="report-preview">
    <div className="workspace-heading-row"><h2>Report ready</h2>
      <div className="report-export-actions">
        <button type="button" onClick={print}>PDF / Print</button>
        <button type="button" onClick={() => downloadReport(report, 'html')}>Export HTML</button>
        <button type="button" onClick={() => downloadReport(report, 'json')}>Export JSON</button>
      </div>
    </div>
    {printError && <p role="alert" className="error-notice">{printError}</p>}
    <p className="report-target-line">{report.target_url || report.target} · {report.mode === 'collected' ? 'Previously collected evidence · ' + report.collected_calls + ' API calls' : 'Scope: ' + report.investigation_scope}</p>
    <p className="data-source">Generated: {formatDateTime(report.generated_at, { utc: true, compact: true })}{report.retried_at ? ' · Retried: ' + formatDateTime(report.retried_at, { utc: true, compact: true }) : ''}{report.cancelled ? ' · Cancelled — partial report' : ''}</p>
    <div className="report-compact-counts">
      <span><strong>{report.results.length}</strong> sections</span>
      <span><strong>{report.results.filter(row => row.status === 'ok').length}</strong> completed</span>
      <span><strong>{report.results.filter(row => row.status === 'no_data').length}</strong> no data</span>
      <span><strong>{report.results.filter(row => !['ok','no_data'].includes(row.status)).length}</strong> incomplete / failed</span>
      <span><strong>{findings.length}</strong> findings</span>
    </div>
    {onRetry && <RetryList disabled={busy} onRetry={onRetry} allLabel="Retry failed checks"
      items={retryableRows(report).map(row => ({ id: row.key, label: row.label, status: row.status === 'cancelled' ? 'error' : reportStatus({ status: row.status }), reason: statusReason(row.status, { report: row }) }))} />}
    <button className="workspace-text-button" type="button" aria-expanded={visible} onClick={() => setExpanded(!visible)}>{visible ? 'Hide report details' : 'Show report details'}</button>
    {visible && <div className="report-expanded-preview">
    <h3>Investigation Summary</h3>
    <div className="sitecheck-compact-table"><table><thead><tr><th>Analysis</th><th>Status</th><th>Checked at (UTC)</th></tr></thead>
      <tbody>{report.results.map(row => <tr key={row.key}><td><a href={'#report-' + row.key}>{row.label}</a></td><td><ReportStatus row={row}/>{row.reused && <small className="data-source"> · Reused</small>}</td><td>{formatDateTime(row.checked_at, { utc: true, compact: true, fallback: '—' })}</td></tr>)}</tbody>
    </table></div>
    <h3>Key findings</h3>
    {findings.length ? <div className="sitecheck-compact-table"><table><thead><tr><th>Severity</th><th>Finding</th><th>Evidence</th></tr></thead><tbody>{findings.map((f, i) => <tr key={i}><td>{f.severity}</td><td>{f.title}<small className="data-source">{f.section}</small></td><td>{f.evidence}</td></tr>)}</tbody></table></div>
      : <p className="data-source">No key findings in selected observations. This does not establish safety.</p>}
    {report.results.map(row => <section key={row.key} id={'report-' + row.key} className="report-result">
      <div className="workspace-heading-row"><h3>{row.label}</h3><ReportStatus row={row}/></div>
      <p className="data-source">{row.target || 'Target not available'} · {row.source} · {formatDateTime(row.checked_at, { utc: true, compact: true, fallback: '—' })}{row.reused ? ' · Reused evidence' : ''}{row.observation ? ' · API call ' + row.observation : ''}{row.provider_target && row.provider_target !== row.target ? ' · Provider target: ' + row.provider_target : ''}</p>
      {row.error && <p className="error-notice">{row.error.message}</p>}
      {row.warnings?.map((warning, i) => <p key={i} className="data-source">{warning}</p>)}
      {(row.status === 'no_data' || emptyEvidence(row.data)) && <p className="report-data-empty">{missingEvidenceLabel(row)}</p>}
      {!emptyEvidence(row.data) && <details className="report-evidence"><summary>Collected evidence</summary>
        <div className="report-evidence-table report-evidence-value"><table><tbody>{reportEvidenceEntries(row).map(([label, value]) => <tr key={label}><th>{label}</th><td><EvidenceValue value={value}/></td></tr>)}</tbody></table>
          {hostRows(row)?.length > 0 && <><h4>Discovered hostnames · {hostRows(row).length}</h4><table className="report-host-table"><thead><tr><th>Hostname</th><th>Providers</th></tr></thead><tbody>{hostRows(row).map(([host, sources]) => <tr key={host}><td>{host}</td><td>{sources || 'No data'}</td></tr>)}</tbody></table></>}
          {hostRows(row)?.length === 0 && <p className="report-data-empty">No data — no hostnames included.</p>}
        </div></details>}
    </section>)}
    <h3>Data sources & limitations</h3><ul className="report-limitations">{report.limitations.map(value => <li key={value}>{value}</li>)}</ul></div>}
  </section>
}

export default function ReportBuilder() {
  const { domain } = useParams()
  const { state, pathname } = useLocation()
  const inventory = useNetworkInventory()
  const { saved } = useInvestigation()
  const { report, setReport, transfer, setTransfer } = useReportRun()
  const [target, setTarget] = useState(() => getInitialTargetURL(domain, state?.initialTargetURL))
  const [mode, setMode] = useState('selected')
  const [subdomainLimit, setSubdomainLimit] = useState(15)
  const [dnsCheckLimit, setDnsCheckLimit] = useState(15)
  const existing = useMemo(() => pathname.endsWith('/report') ? collectedSnapshot(domain) : { calls: 0, dropped: 0, results: [] }, [domain, pathname])
  const [template, setTemplate] = useState('Custom Report')
  const [selected, setSelected] = useState([])
  const [consent, setConsent] = useState(false)
  const [progress, setProgress] = useState({})
  const [running, setRunning] = useState(false)
  const [retryCount, setRetryCount] = useState(0)
  const [error, setError] = useState('')
  const controller = useRef(null)
  useEffect(() => () => controller.current?.abort(), [])
  const items = ALL_REPORT_ITEMS.filter(item => selected.includes(item.key))
  const requiresConsent = items.some(item => item.external)
  let ctx = null
  try { ctx = reportContext(domain, inventory.scope, target, { consent, subdomainLimit, dnsCheckLimit, verification: inventory.verification,
    manualEvidence: saved.find(item => item.root === domain && item.target_url === getInitialTargetURL(domain, target))?.hunting?.reputation }) } catch { /* invalid target shown before running */ }
  const normalizedNotice = ctx ? omittedURLNotice(ctx) || (state?.initialTargetURL === ctx.targetURL && target === ctx.targetURL ? omittedURLNotice(state) : '') : ''
  const ready = ctx ? reuseEstimate(items, ctx) : 0
  const finished = Object.values(progress).filter(s => s !== 'checking').length
  const alter = (keys, enable) => {
    setTemplate('Custom Report')
    setSelected(previous => enable ? [...new Set([...previous, ...keys])] : previous.filter(key => !keys.includes(key)))
  }
  function generateCollected() {
    if (!existing.calls || running) return
    setReport(buildCollectedReport(domain, existing))
    requestAnimationFrame(() => document.getElementById('report-preview')?.scrollIntoView({ block: 'start' }))
  }
  async function generate() {
    if (!ctx || !items.length || running || (requiresConsent && !consent)) return
    const current = new AbortController()
    controller.current = current
    setRunning(true); setError(''); setProgress({}); setReport(null); setRetryCount(0)
    // Whole-run deadline, in addition to existing backend provider timeouts.
    const timer = setTimeout(() => current.abort(), 240000)
    try {
      const output = await runReport(items, ctx, { signal: current.signal, onTransfer: evidence => { if (controller.current === current) setTransfer(evidence) }, onUpdate: (id, status) => {
        if (controller.current === current) setProgress(prev => ({ ...prev, [id]: status }))
      } })
      if (controller.current === current) {
        setReport(output)
        requestAnimationFrame(() => document.getElementById('report-preview')?.scrollIntoView({ block: 'start' }))
      }
    } catch (err) { if (controller.current === current) setError(err.message) }
    finally {
      clearTimeout(timer)
      if (controller.current === current) { controller.current = null; setRunning(false) }
    }
  }
  // Repeats only the named report rows, with the original target and limits.
  async function retry(keys) {
    if (!report || running) return
    const plan = retryPlan(report, keys)
    if (plan.some(item => item.external) && !consent) {
      setError('Confirm sharing public indicators with reputation providers (in Report Summary) before retrying those checks.')
      return
    }
    const current = new AbortController()
    controller.current = current
    setRunning(true); setError(''); setProgress({}); setRetryCount(plan.length)
    const timer = setTimeout(() => current.abort(), 240000)
    try {
      const original = reportContext(report.target, report.investigation_scope, report.target_url, {
        consent, subdomainLimit: report.subdomain_limit, dnsCheckLimit: report.dns_check_limit,
        verification: { ...transfer?.inventory?.verification, ...inventory.verification },
        manualEvidence: saved.find(item => item.root === domain && item.target_url === report.target_url)?.hunting?.reputation })
      let evidence = null
      const output = await runReport(plan, original, { retry: true, signal: current.signal, onTransfer: value => { evidence = value }, onUpdate: (id, status) => {
        if (controller.current === current) setProgress(prev => ({ ...prev, [id]: status }))
      } })
      if (controller.current === current) {
        const merged = mergeRetry(report, output, keys)
        setReport(merged)
        setTransfer(mergeTransfer(transfer, evidence, merged))
      }
    } catch (err) { if (controller.current === current) setError(err.message) }
    finally {
      clearTimeout(timer)
      if (controller.current === current) { controller.current = null; setRunning(false) }
    }
  }
  const total = retryCount || items.length
  return <div className="report-builder">
    <WorkspaceWindow label="REPORT_BUILDER">
      <h1>Report Builder</h1>
      <div className="report-mode" aria-label="Report mode">
        <button type="button" disabled={running} aria-pressed={mode === 'selected'} onClick={() => setMode('selected')}>Select analyses</button>
        <button type="button" disabled={running} aria-pressed={mode === 'collected'} onClick={() => setMode('collected')}>Use collected evidence ({existing.calls})</button>
      </div>
      {mode === 'selected' && <div className="report-target-config">
        <label htmlFor="report-url">Target URL</label>
        <input id="report-url" value={target} disabled={running} onChange={event => setTarget(event.target.value)} spellCheck={false}/>
        {!ctx && <p className="error-notice">Enter an HTTP or HTTPS URL belonging to {domain}.</p>}
        {ctx && normalizedNotice && <p className="target-normalization-notice" role="status">{normalizedNotice} <strong>Effective URL: {ctx.targetURL}</strong></p>}
        <label htmlFor="report-scope">Investigation scope</label>
        <select id="report-scope" disabled={running || inventory.allowedScopes.length < 2} value={inventory.scope} onChange={event => inventory.changeScope(event.target.value)}>{inventory.allowedScopes.map(scope => <option key={scope}>{scope}</option>)}</select>
        <span className="data-source">Page checks use the effective URL. IP checks use the first public address returned for the applicable hostname.</span>
      </div>}
      {mode === 'collected' && <><p>Include analysis API responses collected before opening Generate Report. Original targets, provider statuses and timestamps are preserved. No new lookups are performed.</p>
        <p className="data-source">{existing.calls} API calls · {existing.results.length} report sections{existing.dropped ? ' · ' + existing.dropped + ' observations not retained' : ''}. Evidence is held for the current browser investigation; reload clears this history.</p>
        {!existing.calls && <p className="report-data-empty">No data — run analyses first, then return to Generate Report.</p>}
        <button type="button" disabled={!existing.calls || running} onClick={generateCollected}>Generate report from collected evidence</button></>}
    </WorkspaceWindow>
    {mode === 'selected' && <div className="report-builder-grid">
      <section className="panel report-options">
        <div className="workspace-heading-row"><h3>Analyses to include</h3><span className="data-source">{selected.length} selected</span></div>
        <label className="report-template">Template <select value={template} disabled={running} onChange={event => { setTemplate(event.target.value); setSelected(TEMPLATES[event.target.value]) }}>
          {Object.keys(TEMPLATES).map(name => <option key={name}>{name}</option>)}
        </select></label>
        <div className="report-selection-actions">
          <button type="button" disabled={running} onClick={() => alter(ALL_REPORT_ITEMS.filter(i => !i.optional).map(i => i.key), true)}>Select all standard</button>
          <button type="button" disabled={running || !selected.length} onClick={() => { setTemplate('Custom Report'); setSelected([]) }}>Clear</button>
        </div>
        {REPORT_GROUPS.map(group => {
          const available = ALL_REPORT_ITEMS.filter(i => i.tab === group.tab)
          const count = available.filter(i => selected.includes(i.key)).length
          const standard = available.filter(i => !i.optional).map(i => i.key)
          return <details className="report-group" key={group.tab} style={{ '--group-accent': TAB_ACCENTS[group.tab] || '#b2a0e8' }} open>
            <summary><strong>{group.label}</strong><span>{count}/{available.length}</span></summary>
            <div className="report-group-actions"><button type="button" disabled={running} onClick={() => alter(standard, true)}>Select standard</button>
              <button type="button" disabled={running || !count} onClick={() => alter(available.map(i => i.key), false)}>Clear</button></div>
            {available.map(item => <label key={item.key} className="report-check">
              <input type="checkbox" disabled={running} checked={selected.includes(item.key)} onChange={event => alter([item.key], event.target.checked)} />
              <span>{item.label}{item.optional && <small className="data-source"> · Manual selection</small>}</span>
              {running && progress[item.key] && <ReportStatus row={{ status: progress[item.key] }} />}
            </label>)}
            {group.tab === 'discovery' && (selected.includes('discovery:subfinder') || selected.includes('discovery:verification') || selected.includes('discovery:cname')) && <div className="report-config-limits">
              {selected.includes('discovery:subfinder') && <label>Subdomains to include
                <select value={subdomainLimit} disabled={running} onChange={e => setSubdomainLimit(Number(e.target.value))}>{SUBDOMAIN_LIMITS.map(limit => <option key={limit} value={limit}>{limit.toLocaleString()}</option>)}</select>
              </label>}
              {(selected.includes('discovery:verification') || selected.includes('discovery:cname')) && <label>DNS / CNAME checks (maximum)
                <select value={dnsCheckLimit} disabled={running} onChange={e => setDnsCheckLimit(Number(e.target.value))}>{DNS_CHECK_LIMITS.map(limit => <option key={limit} value={limit}>{limit}</option>)}</select>
              </label>}
              <p className="data-source">Non-dynamic hostnames only. Listing more names does not automatically verify them. Checks may finish partially at the report deadline.</p>
            </div>}
          </details>
        })}
      </section>
      <aside className="panel report-builder-summary">
        <h3>Report Summary</h3>
        <dl><dt>Target</dt><dd>{domain}</dd><dt>Selected sections</dt><dd>{selected.length}</dd><dt>Recent exact results</dt><dd>{ready}</dd><dt>Remaining sections</dt><dd>{selected.length - ready}</dd></dl>
        <p className="data-source">Existing backend cache is checked by the original endpoints. Shared requests run once; sections may use the same result.</p>
        {requiresConsent && <label className="report-consent"><input type="checkbox" checked={consent} disabled={running} onChange={e => setConsent(e.target.checked)} />
          <span>I confirm that selected public indicators contain no confidential or personally identifiable information and may be shared with the listed providers.</span></label>}
        <p className="data-source">Selected analyses may contact the target and external providers. Script collection is static and same-origin only. Saved IOC evidence is never automatically rechecked.</p>
        {running ? <><div role="status" className="report-running"><StatusMark status="checking" /> {finished}/{total} finished</div>
          <progress value={finished} max={total} /><button type="button" onClick={() => controller.current?.abort()}>Cancel</button>
          <p className="data-source">Cancellation stops pending requests; already running server/provider work may finish.</p></>
          : <button type="button" className="report-generate" disabled={!ctx || !selected.length || (requiresConsent && !consent)} onClick={generate}>Generate Report</button>}
        {error && <p role="alert" className="error-notice">{error}</p>}
      </aside>
    </div>}
    {report && <ReportPreview key={report.generated_at} report={report} onRetry={mode === 'selected' ? retry : null} busy={running}/>}
    {running && retryCount > 0 && <p role="status" className="data-source">Retrying {retryCount} check(s)…</p>}
  </div>
}
