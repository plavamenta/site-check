import { PanelCheckStatus } from '../shared/AnalysisStatus'
import DocLink from '../shared/DocLink'
import AnalysisState from '../shared/AnalysisState'
import ErrorNotice from '../shared/ErrorNotice'
import { formatDateTime } from '../../utils/formatters'

function date(value) {
  return formatDateTime(value, {
    fallback: '—'
  })
}

function yesNo(value) {
  return value === true ? 'Yes' : value === false ? 'No' : '—'
}

export default function AbuseIPDB({ expanded, onToggle, addresses, selectedIP, onSelect, report, pending, consent, onLookup }) {
  const score = report?.abuse_confidence_score
  const fields = [
    ['ISP', report?.isp],
    ['Country', report?.country],
    ['Usage Type', report?.usage_type],
    ['Tor Exit Node', yesNo(report?.is_tor)],
    ['Whitelisted', yesNo(report?.is_whitelisted)],
    ['Last Reported', date(report?.last_reported_at)]
  ]
  return (
    <section id="rep-abuseipdb" className="panel rep-provider rep-abuseipdb">
      <DocLink anchor="rep-abuseipdb" />
      <button type="button" className="rep-panel-toggle" aria-expanded={expanded} aria-controls="abuse-details" onClick={onToggle}>
        <span>AbuseIPDB<PanelCheckStatus anchor="rep-abuseipdb"/></span><span>{expanded ? '−' : '+'}</span>
      </button>
      {expanded && <div id="abuse-details">
        <p className="panel-description">IP reputation and reported abuse during the last 90 days.</p>
        <div className="rep-actions">
          <select aria-label="Select public IP address" value={selectedIP} disabled={pending || !addresses.length} onChange={e => onSelect(e.target.value)}>
            {!addresses.length && <option value="">No addresses loaded</option>}
            {addresses.map(ip => <option key={ip} value={ip}>{ip}</option>)}
          </select>
          <button type="button" disabled={pending || !consent} onClick={() => onLookup(selectedIP)}> {pending ? 'Checking…' : addresses.length ? 'Check IP' : 'Discover & check IP'}</button>
          <button type="button" className="rep-refresh" title="Refresh IP report" aria-label="Refresh IP report" disabled={pending || !consent || !report?.ip || report.ip !== selectedIP} onClick={() => onLookup(report.ip, true)}>↻</button>
        </div>
        {pending && <AnalysisState kind="loading">Retrieving IP reputation…</AnalysisState>}
        {report && report.status !== 'ok' && (report.error ? <ErrorNotice message={report.error} /> : <AnalysisState>No report available</AnalysisState>)}
        {report?.status === 'ok' && <>
          <p className="data-source">Checked IP: {report.ip} · {report.cached ? 'Cached' : 'Live lookup'}</p>
          <div className="info-grid">
            {[
              ['Abuse Confidence', typeof score === 'number' ? score + '%' : '—'],
              ['Total Reports', report.total_reports ?? '—'],
              ['Distinct Reporters', report.distinct_reporters ?? '—'],
              ...fields
            ].map(([label, value]) => <div className="info-card" key={label}><span>{label}</span><strong>{value ?? '—'}</strong></div>)}
          </div>
          {typeof score === 'number' && <div className="abuse-meter" role="meter" aria-label="Abuse confidence" aria-valuemin={0} aria-valuemax={100} aria-valuenow={score}><div style={{width: score + '%', background: score >= 75 ? 'var(--ed-pink)' : score > 0 ? 'var(--ed-yellow)' : 'var(--ed-mint)'}} /></div>}
          <h4>Recent Abuse Reports</h4>
          {report.reports?.length ? <div className="dns-table-wrapper"><table><thead><tr><th>Reported at</th><th>Category IDs</th><th>Reporter country</th></tr></thead><tbody>
            {report.reports.map((item, i) => <tr key={i}><td>{date(item.reported_at)}</td><td>{item.categories?.join(', ') || '—'}</td><td>{item.country || '—'}</td></tr>)}
          </tbody></table></div> : <AnalysisState>No report details available.</AnalysisState>}
          <p className="data-source">Showing up to 50 recent reports · Checked: {date(report.checked_at)}</p>
        </>}
        <p className="data-source">An IP reputation score is not a website verdict. Shared hosting and CDN addresses may be used by multiple unrelated sites.</p>
      </div>}
    </section>
  )
}
