import { useEffect, useState } from 'react'
import { apiRequest } from '../../api/client'
import { formatEvidenceDate, evidenceDate } from '../../utils/reputationEvidence'

const providers = {
  VirusTotal: ['VirusTotal domain', 'VirusTotal URL'],
  AbuseIPDB: ['AbuseIPDB'],
  URLhaus: ['URLhaus'],
  'urlscan.io': ['urlscan.io'],
  ThreatFox: ['ThreatFox domain', 'ThreatFox IP']
}

const outcomes = {
  ok: 'Responded', no_data: 'Responded · no data', partial: 'Partial response',
  unavailable: 'Unavailable', blocked: 'Blocked / denied', rate_limited: 'Quota reached', error: 'Lookup failed'
}

export default function ProviderHealth({ reports }) {
  const [config, setConfig] = useState(null)
  const [failed, setFailed] = useState(false)
  const [attempt, setAttempt] = useState(0)
  useEffect(() => {
    const controller = new AbortController()
    apiRequest('/api/reputation/provider-health', { signal: controller.signal })
      .then(data => { if (!controller.signal.aborted) { setConfig(data.providers || []); setFailed(false) } })
      .catch(() => { if (!controller.signal.aborted) { setFailed(true); setConfig(null) } })
    return () => controller.abort()
  }, [attempt])

  return <section className="panel reputation-summary">
    <div className="rep-actions"><h3>Provider Health</h3>
      <button type="button" onClick={() => setAttempt(n => n + 1)}>Refresh configuration</button></div>
    {failed && <p className="web-review">Provider configuration could not be retrieved.</p>}
    <div className="dns-table-wrapper"><table className="rep-ioc-table"><thead><tr>
      <th>Provider</th><th>Configuration</th><th>Observed lookup outcomes</th></tr></thead>
      <tbody>{Object.entries(providers).map(([name, names]) => {
        const configured = config?.find(row => row.name === name)?.configured
        const checks = reports.filter(([label, report]) => names.includes(label) && report)
        return <tr key={name}><td><strong>{name}</strong></td>
          <td>{configured === true ? 'Configured' : configured === false ? 'API key missing' : 'Unknown'}</td>
          <td>{checks.length ? checks.map(([label, report]) => <div className="rep-evidence" key={label}>
            <strong>{label}: {report.api ? (outcomes[report.api.status] || 'Unknown') : 'No provider result'}</strong>
            <div className="data-source">{evidenceDate(report.api?.checked_at) ? formatEvidenceDate(report.api.checked_at) : 'No provider timestamp'}
              {report.api?.cached ? ' · cached' : ''}</div>
            {report.error && <small>{report.error}</small>}
          </div>) : 'Not tested'}</td></tr>
      })}</tbody>
    </table></div>
    <p className="data-source">Configuration is checked locally; no provider is pinged. Availability reflects observed lookup outcomes, not real-time uptime or credential validity.</p>
  </section>
}
