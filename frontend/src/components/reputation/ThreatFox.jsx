import { PanelCheckStatus } from '../shared/AnalysisStatus'
import DocLink from '../shared/DocLink'
import AnalysisState from '../shared/AnalysisState'
import { useState } from 'react'
import ErrorNotice from '../shared/ErrorNotice'
import { formatEvidenceDate, isUsableReport, providerEvents } from '../../utils/reputationEvidence'

function IOCReport({ report, pending }) {
  if (pending) return <AnalysisState kind="loading">Retrieving ThreatFox records…</AnalysisState>
  if (!report) return <AnalysisState>Not checked.</AnalysisState>
  return (
    <>
      {report.error && <ErrorNotice message={report.error} />}
      {report.status === 'no_data' && <AnalysisState>No matching IOC records found.</AnalysisState>}
      {report.api?.warnings?.length > 0 && (
        <ul className="data-source">{report.api.warnings.map(warning => <li key={warning}>{warning}</li>)}</ul>
      )}
      {isUsableReport(report) && (
        <>
          <div className="info-grid">
            <div className="info-card"><span>Matching IOC records (returned)</span><strong>{report.returned_count}</strong></div>
            {providerEvents('threatfox', report).map(event => (
              <div className="info-card" key={event.label}>
                <span>{event.label}</span><strong>{formatEvidenceDate(event.at)}</strong>
              </div>
            ))}
          </div>
          {report.iocs?.length > 0 && (
            <div className="dns-table-wrapper">
              <table className="dns-table rep-ioc-table">
                <thead><tr>
                  <th>Indicator (defanged)</th><th>Type / threat</th><th>Malware</th><th>Provider confidence</th>
                  <th>First seen</th><th>Last seen</th><th>Tags</th>
                </tr></thead>
                <tbody>{report.iocs.map(row => (
                  <tr key={row.id}>
                    <td className="rep-indicator">{row.indicator}</td>
                    <td>{row.ioc_type}<div className="data-source">{row.threat_type || '—'}</div></td>
                    <td>{row.malware || '—'}</td>
                    <td>{row.confidence_level == null ? '—' : row.confidence_level + '%'}</td>
                    <td>{formatEvidenceDate(row.first_seen)}</td><td>{formatEvidenceDate(row.last_seen)}</td>
                    <td>{row.tags?.join(', ') || '—'}</td>
                  </tr>
                ))}</tbody>
              </table>
            </div>
          )}
        </>
      )}
      <p className="data-source">
        Target: {report.target || '—'} · Checked: {formatEvidenceDate(report.api?.checked_at || report.checked_at)}
        {report.api?.cached ? ' · Cached' : report.api ? ' · Live lookup' : ''}
      </p>
    </>
  )
}

export default function ThreatFox({ expanded, onToggle, domain, domainReport, ipReport, addresses, consent }) {
  const [selectedIP, setSelectedIP] = useState('')
  const currentIP = addresses.includes(selectedIP) ? selectedIP : addresses.includes(ipReport.report?.target) ? ipReport.report.target : addresses[0] || ''
  return (
    <section id="rep-threatfox" className="panel rep-provider rep-threatfox">
      <DocLink anchor="rep-threatfox" />
      <button className="rep-panel-toggle" type="button" aria-expanded={expanded}
        aria-controls="threatfox-details" onClick={onToggle}>
        <span>ThreatFox<PanelCheckStatus anchor="rep-threatfox"/></span><span>{expanded ? '−' : '+'}</span>
      </button>
      {expanded && <div id="threatfox-details">
        <p className="panel-description">
          Optional IOC lookup. Check the exact hostname or a selected public IP manually;
          ThreatFox is not included in Check Reputation. No IOC is contacted or submitted.
          Listings have limited retention; no match does not establish safety.
        </p>
        <h4>Domain: {domain}</h4>
        <div className="rep-actions">
          <button type="button" disabled={!consent || domainReport.pending} onClick={() => domainReport.lookup(!!domainReport.report)}>
            {domainReport.report ? 'Refresh domain report' : 'Check domain'}
          </button>
        </div>
        <IOCReport report={domainReport.report} pending={domainReport.pending} />
        <h4>Public IP (optional)</h4>
        <div className="rep-actions">
          <select aria-label="ThreatFox public IP" value={currentIP} disabled={!addresses.length || ipReport.pending}
            onChange={event => setSelectedIP(event.target.value)}>
            {!addresses.length && <option value="">No public IP addresses discovered</option>}
            {addresses.map(ip => <option key={ip} value={ip}>{ip}</option>)}
          </select>
          <button type="button" disabled={!currentIP || !consent || ipReport.pending}
            onClick={() => ipReport.lookup(currentIP, ipReport.report?.target === currentIP)}>
            Check IP
          </button>
        </div>
        {!addresses.length && <p className="data-source">Run Check Reputation to discover public IP addresses first.</p>}
        <IOCReport report={ipReport.report} pending={ipReport.pending} />
        <p className="data-source">IP:port listings describe reported infrastructure endpoints, not confirmed compromise of every website sharing that IP.</p>
      </div>}
    </section>
  )
}
