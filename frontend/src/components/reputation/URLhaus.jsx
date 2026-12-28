import { PanelCheckStatus } from '../shared/AnalysisStatus'
import DocLink from '../shared/DocLink'
import AnalysisState from '../shared/AnalysisState'
import ErrorNotice from '../shared/ErrorNotice'
import { providerEvents, formatEvidenceDate } from '../../utils/reputationEvidence'
export default function URLhaus({ expanded, onToggle, report, pending, consent, onRefresh }) {
  const fields = [
    ['Recorded URLs (total)', report?.url_count],
    ['Online (returned)', report?.online_count],
    ['Offline (returned)', report?.offline_count],
    ['Unknown (returned)', report?.unknown_count],
    ['First Seen (UTC)', report?.first_seen],
    ...providerEvents('urlhaus', report).map(event => [event.label, formatEvidenceDate(event.at)]),
    ['SURBL', report?.blacklists?.surbl],
    ['Spamhaus DBL', report?.blacklists?.spamhaus_dbl]
  ]
  return (
    <section id="rep-urlhaus" className="panel rep-provider rep-urlhaus">
      <DocLink anchor="rep-urlhaus" />
      <button className="rep-panel-toggle" type="button" aria-expanded={expanded}
        aria-controls="urlhaus-details" onClick={onToggle}>
        <span>URLhaus<PanelCheckStatus anchor="rep-urlhaus"/></span><span>{expanded ? '−' : '+'}</span>
      </button>
      {expanded && (
        <div id="urlhaus-details">
          <p className="panel-description">Known malware distribution URLs associated with the exact hostname.</p>
          <div className="rep-actions">
            <button type="button" className="rep-refresh" title="Refresh URLhaus report"
              aria-label="Refresh URLhaus report" disabled={pending || !consent} onClick={onRefresh}>
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <path d="M20 11a8 8 0 1 0-2.3 6.7"/><path d="M20 4v7h-7"/>
              </svg>
            </button>
          </div>
          {pending && <AnalysisState kind="loading">Retrieving URLhaus results…</AnalysisState>}
          {!pending && !report && <AnalysisState>Use Check Reputation to retrieve a report.</AnalysisState>}
          {!pending && report?.error && <ErrorNotice message={report.error} />}
          {!pending && report?.status === 'no_data' && <AnalysisState>No records found for this hostname. This does not establish that it is safe.</AnalysisState>}
          {!pending && report?.status === 'ok' && (
            <>
              <div className="info-grid">
                {fields.map(([label, value]) => (
                  <div className="info-card" key={label}><span>{label}</span><strong>{value ?? 'Not available'}</strong></div>
                ))}
              </div>
              <h4>Recorded Malware URLs</h4>
              <p className="panel-description">Showing {report.returned_count} returned entries. URL statuses describe these entries, not the entire host.</p>
              <div className="dns-table-wrapper">
                <table className="dns-table">
                  <thead><tr><th>URL (defanged)</th><th>Status</th><th>Added (UTC)</th><th>Threat</th><th>Tags</th></tr></thead>
                  <tbody>
                    {(report.urls || []).map((item, index) => (
                      <tr key={item.id ?? index}>
                        <td style={{overflowWrap: 'anywhere'}}>{item.url || '—'}</td>
                        <td>{item.status || 'Unknown'}</td>
                        <td>{item.date_added || '—'}</td>
                        <td>{item.threat || '—'}</td>
                        <td>{item.tags.join(', ') || '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
          {report?.checked_at && <p className="data-source">Source: URLhaus · {report.target} · {report.cached ? 'Cached lookup' : 'Live lookup'} · {new Date(report.checked_at).toLocaleString()}</p>}
          <p className="data-source">Historical listings do not necessarily indicate current compromise. URLs are displayed as non-clickable indicators.</p>
        </div>
      )}
    </section>
  )
}

