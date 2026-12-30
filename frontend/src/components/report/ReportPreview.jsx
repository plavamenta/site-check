import { useState } from 'react'
import { useLocation } from 'react-router'
import RetryList from '../shared/RetryList'
import StatusMark from '../shared/StatusMark'
import FindingExplanation from '../shared/FindingExplanation'
import { retryableRows } from '../../utils/reportRetry'
import { statusReason } from '../../utils/retry'
import { reportStatus, countResults } from '../../utils/analysisStatus'
import { downloadReport, printReport, reportFindings, evidenceEntries, emptyEvidence, missingEvidenceLabel, hostRows, reportEvidenceEntries } from '../../utils/reportExport'
import { formatDateTime } from '../../utils/formatters'

export function ReportStatus({ row }) {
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
export default function ReportPreview({ report, onRetry, busy, title = 'Report ready', defaultExpanded = false }) {
  const findings = reportFindings(report)
  const { hash } = useLocation()
  const [expanded, setExpanded] = useState(null)
  const visible = expanded ?? (defaultExpanded || (hash.startsWith('#report-') && hash !== '#report-preview'))
  const [printError, setPrintError] = useState('')
  function print() {
    setPrintError('')
    try { printReport(report) } catch (error) { setPrintError(error.message) }
  }
  return <section className="panel report-preview" id="report-preview">
    <div className="workspace-heading-row"><h2>{title}</h2>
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
      <span><strong>{countResults(report.results).incomplete}</strong> incomplete</span>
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
    {findings.length ? <div className="sitecheck-compact-table"><table><thead><tr><th>Severity</th><th>Finding</th><th>Evidence</th></tr></thead><tbody>{findings.map((f, i) => <tr key={i}><td>{f.severity}</td><td>{f.title}<small className="data-source">{f.section}</small></td><td>{f.evidence}<FindingExplanation finding={f}/></td></tr>)}</tbody></table></div>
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
