import { useAnalysisError } from '../../hooks/useAnalysisError'
import { useCheckAllStep } from '../../hooks/useCheckAll'
import AnalysisState from '../shared/AnalysisState'
import { useAnalysisCheck } from '../../hooks/useAnalysisStatus'
import APIOutcomeNotice from '../shared/APIOutcomeNotice'
import { useEffect, useRef, useState } from 'react'
import { apiRequest } from '../../api/client'
import ErrorNotice from '../shared/ErrorNotice'

function CheckActions({ domain, endpoint, report, onReport, label }) {
  const request = useRef(null)
  const [pending, setPending] = useState(false)
  const [error, setError, failure] = useAnalysisError()
  useCheckAllStep(endpoint === 'public-documents' ? 'documents' : 'tls', () => check(), { retry: () => check(true), busy: pending })
  useAnalysisCheck('server-side', endpoint === 'public-documents' ? 'documents' : 'tls', report, { loading: pending, error, failure })
  useEffect(() => () => request.current?.abort(), [])
  async function check(refresh = false) {
    if (request.current) return
    const controller = new AbortController()
    request.current = controller
    setPending(true)
    setError(null)
    try {
      const data = await apiRequest('/api/server-side/' + endpoint + '/' + encodeURIComponent(domain) + (refresh ? '?refresh=true' : ''),
        { signal: controller.signal, keepReport: true, errorMessage: label + ' failed' })
      if (!controller.signal.aborted) onReport(data)
    } catch (err) {
      if (!controller.signal.aborted) setError(err)
    } finally {
      if (request.current === controller) request.current = null
      if (!controller.signal.aborted) setPending(false)
    }
  }
  return (
    <>
      <div className="web-actions">
        <button type="button" className="web-check-button" disabled={pending} onClick={() => check()}>{pending ? 'Checking…' : label}</button>
        <button type="button" className="web-refresh" title="Refresh check" aria-label="Refresh check" disabled={pending || !report} onClick={() => check(true)}>↻</button>
      </div>
      {pending && <AnalysisState kind="loading">Running check…</AnalysisState>}
      {error && <ErrorNotice message={error} />}
      <APIOutcomeNotice report={report} />
      {report?.checked_at && <p className="data-source">Checked: {new Date(report.checked_at).toLocaleString()} · {report.cached ? 'Cached result' : 'Live check'}</p>}
    </>
  )
}

function Sample({ label, values }) {
  if (!values?.length) return null
  return <details className="sitecheck-doc-sample"><summary>{label}</summary><ul>{values.map((value, i) => <li key={i}>{value}</li>)}</ul></details>
}

function DocumentDetails({ doc }) {
  const data = doc.details
  if (!data) return <span>{doc.reason || '—'}</span>
  if (doc.document === 'security.txt') return <>
    <div>{data.contacts.length} sampled contact(s) · Expiry: {data.expiry_status}</div>
    <Sample label="Contacts" values={data.contacts} />
    <Sample label="Expiry date" values={data.expires} />
    <Sample label="Policy" values={data.policy} />
    <Sample label="Canonical" values={data.canonical} />
    <Sample label="Preferred languages" values={data.preferred_languages} />
  </>
  if (doc.document === 'robots.txt') return <>
    <div>{data.counts['user-agent']} user-agent · {data.counts.allow} Allow · {data.counts.disallow} Disallow · {data.counts.sitemap} Sitemap</div>
    {Object.entries(data.samples).map(([label, values]) => <Sample key={label} label={label} values={values} />)}
  </>
  return <>
    <div>{data.kind} · {data.entry_count} entries · {data.location_count} locations</div>
    <Sample label="Sample locations" values={data.locations} />
  </>
}

const docStatuses = { present: 'Present', missing: 'Not found (404/410)', unavailable: 'Unavailable', unrecognized: 'Unrecognized response' }
export function PublicDocuments({ domain, report, onReport }) {
  return <>
    <p className="panel-description">Check standard public documents at the selected hostname, independent of the target page URL.</p>
    <CheckActions domain={domain} endpoint="public-documents" label="Check public documents" report={report} onReport={onReport} />
    {report && <div className="sitecheck-compact-table"><table>
      <thead><tr><th>Document</th><th>Path</th><th>Status</th><th>Observed content</th></tr></thead>
      <tbody>{report.documents.map(doc => <tr key={doc.document}>
        <td>{doc.document}</td><td>{doc.path}</td>
        <td><span className={doc.status === 'present' ? 'web-present' : 'web-unknown'}>{docStatuses[doc.status] || doc.status}</span></td>
        <td><DocumentDetails doc={doc} />
          {doc.chain?.length > 0 && <Sample label="HTTP observations" values={doc.chain.map(hop => hop.http_status + ' · ' + hop.url)} />}
        </td>
      </tr>)}</tbody>
    </table></div>}
    <p className="data-source">Same-host HTTPS only, up to ten redirects per request and 256 KiB per file. References are displayed as bounded samples and never followed. robots.txt is not access control; document absence is not a vulnerability.</p>
  </>
}

const tlsStatuses = { supported: 'Supported', rejected: 'Protocol rejected', inconclusive: 'Inconclusive' }
export function TLSCapabilities({ domain, report, onReport }) {
  return <>
    <p className="panel-description">Test TLS 1.0–1.3 on one validated public endpoint, plus four TLS 1.2 cipher samples when TLS 1.2 is accepted.</p>
    <CheckActions domain={domain} endpoint="tls-capabilities" label="Check TLS versions" report={report} onReport={onReport} />
    {report && <>
      <p className="data-source">{report.domain} · Endpoint: {report.connected_ip || 'Unavailable'} · Port 443</p>
      {report.error && <ErrorNotice message={report.error} />}
      <div className="sitecheck-compact-table"><table>
        <thead><tr><th>Version</th><th>Observation</th><th>Negotiated cipher suite</th><th>Bits</th><th>Note</th></tr></thead>
        <tbody>{report.versions.map(v => <tr key={v.version}>
          <td>{v.version}</td>
          <td className={v.status === 'supported' && ['TLS 1.0', 'TLS 1.1'].includes(v.version) ? 'web-review' : v.status === 'supported' ? 'web-present' : 'web-unknown'}>{tlsStatuses[v.status]}</td>
          <td>{v.cipher || '—'}</td><td>{v.bits ?? '—'}</td><td>{v.reason || (['TLS 1.0', 'TLS 1.1'].includes(v.version) && v.status === 'supported' ? 'Deprecated protocol' : '—')}</td>
        </tr>)}</tbody>
      </table></div>
      {report.cipher_samples?.length > 0 && <>
        <h4>TLS 1.2 cipher samples</h4>
        <div className="sitecheck-compact-table"><table>
          <thead><tr><th>Offered cipher</th><th>Observation</th><th>Negotiated cipher</th><th>Note</th></tr></thead>
          <tbody>{report.cipher_samples.map(v => <tr key={v.offered_cipher}>
            <td>{v.offered_cipher}</td><td>{tlsStatuses[v.status]}</td><td>{v.cipher || '—'}</td><td>{v.reason || '—'}</td>
          </tr>)}</tbody>
        </table></div>
      </>}
    </>}
    <p className="data-source">Bounded cipher sample, not an exhaustive list; TLS 1.3 shows the negotiated suite only. Results apply to the displayed IP and hostname. A failed handshake is inconclusive unless the peer explicitly rejected the version. Certificate and hostname checks stay enabled.</p>
  </>
}
