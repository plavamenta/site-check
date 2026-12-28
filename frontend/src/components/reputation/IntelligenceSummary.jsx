import StatusMark from '../shared/StatusMark'
import { reportStatus } from '../../utils/analysisStatus'
import { formatEvidenceDate, isUsableReport, providerEvents } from '../../utils/reputationEvidence'

const STATES = {
  no_data: 'No data',
  unavailable: 'Unavailable',
  blocked: 'Access blocked',
  rate_limited: 'Rate limited',
  error: 'Lookup failed',
  partial: 'Partial result'
}

function summarize(provider, report) {
  if (!report) return ['—', 'Not checked']
  if (!isUsableReport(report)) {
    const status = report.status
    if (provider === 'threatfox' && report.provider_status === 'illegal_search_term' && status === 'blocked') {
      return ['No verdict', 'Search term rejected']
    }
    if (status === 'no_data' && report.error) return [report.error, 'Not checked']
    return [
      status === 'no_data' ? 'No matching records' : '—',
      status === 'unavailable' && report.error?.includes('key not configured')
        ? 'Not configured' : STATES[status] || 'Lookup failed'
    ]
  }

  let result, status
  switch (provider) {
    case 'virustotal': {
      const stats = report.stats || {}
      const flagged = (stats.malicious || 0) + (stats.suspicious || 0)
      const evaluated = (stats.harmless || 0) + (stats.undetected || 0) + flagged
      result = flagged + ' / ' + report.total_engines + ' flagged'
      status = flagged > 0 ? 'Flagged' : evaluated > 0 ? 'No detections' : 'Inconclusive'
      break
    }
    case 'abuseipdb':
      result = typeof report.abuse_confidence_score === 'number'
        ? report.abuse_confidence_score + '% abuse confidence' : 'Score unavailable'
      status = report.total_reports > 0 ? 'Reports found' : report.total_reports === 0 ? 'No reports' : 'Unknown'
      break
    case 'urlhaus':
      result = (report.url_count ?? 'Unknown number of') + ' recorded URLs'
      status = 'Listed'
      break
    case 'urlscan':
      result = (report.total_scans == null ? 'Count unavailable' : report.total_scans +
        (report.total_capped ? '+' : '') + ' scans') +
        (report.malicious_count > 0 ? ' · ' + report.malicious_count + ' flagged (returned)' : '')
      status = report.malicious_count > 0 ? 'Flagged scans' : 'Historical scans'
      break
    case 'threatfox':
      result = report.returned_count + ' matching IOC records'
      status = report.returned_count > 0 ? 'Listed indicators' : 'Inconclusive'
      break
    default:
      return ['—', 'Unknown']
  }
  return [result, report.status === 'partial' ? 'Partial · ' + status : status]
}

export default function IntelligenceSummary({
  reports, pending, onOpen,
  abuse, abusePending, onAbuseOpen,
  urlhaus, urlhausPending, onURLhausOpen,
  urlscan, urlscanPending, onURLScanOpen,
  threatfox, threatfoxPending, threatfoxIP, threatfoxIPPending, onThreatFoxOpen
}) {
  const rows = [
    { id: 'vt-domain', provider: 'virustotal', name: 'VirusTotal', target: 'Domain', report: reports.domain,
      pending: pending === 'domain', open: () => onOpen('domain') },
    { id: 'vt-url', provider: 'virustotal', name: 'VirusTotal', target: 'URL', report: reports.url,
      pending: pending === 'url', open: () => onOpen('url') },
    { id: 'abuseipdb', provider: 'abuseipdb', name: 'AbuseIPDB', target: abuse?.ip || 'IP address',
      report: abuse, pending: abusePending, open: onAbuseOpen },
    { id: 'urlhaus', provider: 'urlhaus', name: 'URLhaus', target: urlhaus?.target || 'Host',
      report: urlhaus, pending: urlhausPending, open: onURLhausOpen },
    { id: 'urlscan', provider: 'urlscan', name: 'urlscan.io', target: urlscan?.target || 'Host',
      report: urlscan, pending: urlscanPending, open: onURLScanOpen },
    { id: 'threatfox', provider: 'threatfox', name: 'ThreatFox', target: threatfox?.target || 'Domain (optional)',
      report: threatfox, pending: threatfoxPending, open: onThreatFoxOpen },
    { id: 'threatfox-ip', provider: 'threatfox', name: 'ThreatFox', target: threatfoxIP?.target || 'IP (optional)',
      report: threatfoxIP, pending: threatfoxIPPending, open: onThreatFoxOpen }
  ]
  return (
    <div className="dns-table-wrapper">
      <table className="rep-intelligence-table">
        <thead><tr>
          <th>Provider</th><th>Target</th><th>Result</th><th>Provider interpretation</th><th>Analysis status</th><th>Provider evidence time</th><th>Checked at</th>
        </tr></thead>
        <tbody>
          {rows.map(row => {
            const [result, status] = summarize(row.provider, row.report)
            const events = providerEvents(row.provider, row.report)
            return (
              <tr key={row.id} className={'summary-' + row.provider}>
                <td><button type="button" className="rep-summary-link" onClick={row.open}>{row.name}</button></td>
                <td>{row.target}</td>
                <td><span className={!row.pending && isUsableReport(row.report) ? 'summary-result' : ''}>
                  {row.pending ? 'Retrieving…' : result}
                </span></td>
                <td>{row.pending ? '—' : row.provider === 'threatfox' && !row.report ? 'Manual lookup' : status}</td>
                <td><StatusMark status={reportStatus(row.report, { loading: row.pending })} cached={row.report?.api?.cached}/></td>
                <td>{events.length ? events.map(event => (
                  <div className="rep-event-time" key={event.label}>
                    <small>{event.label}</small><div>{formatEvidenceDate(event.at)}</div>
                  </div>
                )) : '—'}</td>
                <td>{formatEvidenceDate(row.report?.api?.checked_at || row.report?.checked_at)}
                  {row.report?.api?.cached && <div className="data-source">Cached</div>}
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}
