import { PanelCheckStatus } from '../shared/AnalysisStatus'
import DocLink from '../shared/DocLink'
import AnalysisState from '../shared/AnalysisState'
import ErrorNotice from '../shared/ErrorNotice'
import { formatDateTime } from '../../utils/formatters'
import { providerEvents, formatEvidenceDate } from '../../utils/reputationEvidence'

function formatDate(value) {
  return formatDateTime(value, {
    utc: true
  })
}

function verdict(value) {
  return value === true ? 'Flagged' : value === false ? 'Not flagged' : 'Unknown'
}

export default function URLScan({ expanded, onToggle, report, pending, consent, onRefresh }) {
  const latest = report?.latest_scan
  const fields = [
    ['Total Matching Scans', report?.total_scans == null ? null : report.total_scans + (report.total_capped ? '+' : '')],
    ['Returned Scans', report?.returned_count],
    ['Flagged (returned)', report?.malicious_count],
    ['Unknown Verdict (returned)', report?.unknown_count],
    ['Latest Scan', formatDate(latest?.scanned_at)],
    ...providerEvents('urlscan', report).filter(event => event.label.includes('flagged')).map(event => [event.label, formatEvidenceDate(event.at)]),
    ['Latest Verdict', verdict(latest?.malicious)],
    ['Page Title', latest?.title],
    ['HTTP Status', latest?.http_status],
    ['Observed IP', latest?.ip],
    ['IP Country', latest?.country],
    ['Web Server', latest?.server]
  ]

  return (
    <section id="rep-urlscan" className="panel rep-provider rep-urlscan">
      <DocLink anchor="rep-urlscan" />
      <button type="button" className="rep-panel-toggle" aria-expanded={expanded}
        aria-controls="urlscan-details" onClick={onToggle}>
        <span>urlscan.io<PanelCheckStatus anchor="rep-urlscan"/></span><span>{expanded ? '−' : '+'}</span>
      </button>
      {expanded && (
        <div id="urlscan-details">
          <p className="panel-description">Historical public scans of the exact page hostname. No new scan is submitted.</p>
          <div className="rep-actions">
            <button type="button" className="rep-refresh" title="Refresh urlscan.io report"
              aria-label="Refresh urlscan.io report" disabled={pending || !consent} onClick={onRefresh}>
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <path d="M20 11a8 8 0 1 0-2.3 6.7"/><path d="M20 4v7h-7"/>
              </svg>
            </button>
          </div>
          {pending && <AnalysisState kind="loading">Retrieving historical scans…</AnalysisState>}
          {!pending && !report && <AnalysisState>Use Check Reputation to retrieve a report.</AnalysisState>}
          {!pending && report?.error && <ErrorNotice message={report.error} />}
          {!pending && report?.status === 'no_data' && <AnalysisState>No matching public scans found.</AnalysisState>}
          {!pending && report?.status === 'ok' && (
            <>
              <div className="info-grid">
                {fields.map(([label, value]) => (
                  <div className="info-card" key={label}>
                    <span>{label}</span><strong>{value ?? 'Not available'}</strong>
                  </div>
                ))}
              </div>
              <h4>Historical Scans</h4>
              <p className="panel-description">Up to 50 recent public scans. Missing verdicts are unknown.
                {report.search_date_limit_days != null && ` Search history limited to ${report.search_date_limit_days} days by the provider.`}</p>
              <div className="dns-table-wrapper">
                <table className="dns-table">
                  <thead><tr><th>Scanned At</th><th>Page Title</th><th>IP Address</th><th>HTTP Status</th><th>Verdict</th><th>Report</th></tr></thead>
                  <tbody>
                    {(report.scans || []).map((scan, i) => (
                      <tr key={scan.id ?? i}>
                        <td>{formatDate(scan.scanned_at)}</td>
                        <td style={{overflowWrap: 'anywhere'}}>{scan.title || '—'}</td>
                        <td>{scan.ip || '—'}</td>
                        <td>{scan.http_status ?? '—'}</td>
                        <td>{verdict(scan.malicious)}</td>
                        <td>{scan.report_url ? <a href={scan.report_url} target="_blank" rel="noopener noreferrer">View report ↗</a> : '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
          {report?.checked_at && <p className="data-source">Source: urlscan.io · {report.target} · {report.cached ? 'Cached lookup' : 'Live lookup'} · {formatDate(report.checked_at)}</p>}
          <p className="data-source">Historical observations are not a current safety assessment. No flagged scans does not establish safety.</p>
        </div>
      )}
    </section>
  )
}
