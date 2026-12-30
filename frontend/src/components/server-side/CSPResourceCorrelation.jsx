import { useState, useSyncExternalStore } from 'react'
import { collectedRevision, collectedSnapshot, subscribeCollected } from '../../utils/collectedEvidence'
import { collectedClientPage, collectedServerPage, correlateCSP } from '../../utils/cspCorrelation'
import { formatDateTime } from '../../utils/formatters'
import AnalysisState from '../shared/AnalysisState'

export default function CSPResourceCorrelation({ domain, result, targetURL, clientReport }) {
  useSyncExternalStore(subscribeCollected, collectedRevision, collectedRevision)
  const [filter, setFilter] = useState('')
  const [limit, setLimit] = useState(15)
  let target
  try { target = new URL(targetURL).href } catch { target = null }
  const snapshot = collectedSnapshot(domain)
  const server = clientReport ? collectedServerPage(snapshot, target, clientReport.page_url) : result
  const client = clientReport?.summary ? { ...clientReport, checkedAt: clientReport.api?.checked_at || clientReport.checked_at,
    partial: clientReport.status === 'partial' || clientReport.truncated } : server && collectedClientPage(snapshot, target, server.url)
  const rows = correlateCSP(server, client)
  const matching = rows?.filter(row => !filter || row.enforced === filter)
  return <div className="web-csp-correlation">
    <h4>CSP &amp; Client-Side Resource Correlation</h4>
    <p className="panel-description">Compares static resource references collected for the same requested and displayed final URL with the sampled HTTP CSP policies. No additional resource requests are made.</p>
    {!rows ? <AnalysisState>Collect Server-Side and Client-Side results for the same URL and HTTP status. Incomplete headers or unmatched pages cannot be correlated.</AnalysisState> :
      rows.length === 0 ? <AnalysisState>No supported resource references in the collected page.</AnalysisState> : <>
        <p className="data-source">Server-Side observation: {formatDateTime(server.api?.checked_at || server.checked_at, { utc: true })} · Client-Side: {formatDateTime(client.checkedAt, { utc: true })} · {client.partial ? 'Partial' : 'Collected'} · up to 400 references</p>
        <div className="web-actions"><select aria-label="Enforced CSP comparison filter" value={filter} onChange={e => { setFilter(e.target.value); setLimit(15) }}>
          <option value="">All comparisons</option>{['No source match', 'Source match', 'Indeterminate', 'Not restricted', 'No policy'].map(s => <option key={s}>{s}</option>)}
        </select><span className="data-source">{matching.length} matching references</span></div>
        <div className="dns-table-wrapper"><table className="web-cors-table"><thead><tr>
          <th>Observed resource</th><th>Directive / fallback</th><th>Enforced</th><th>Report-only</th>
        </tr></thead><tbody>{matching.slice(0, limit).map(row => <tr key={row.directive + row.url}>
          <td className="web-cors-value">{row.url}<div className="data-source">{row.kind}</div></td><td>{row.directive}</td>
          <td className={row.enforced === 'No source match' ? 'web-review' : ''}>{row.enforced}</td><td>{row.reportOnly}</td>
        </tr>)}</tbody></table></div>
        {matching.length > limit && <button type="button" onClick={() => setLimit(n => n + 15)}>Show more resources</button>}
      </>}
    <p className="data-source">Source matching is not proof of browser allowance or blocking. Nonce/hash trust, strict-dynamic, complex path/port rules, meta CSP, runtime requests, resource redirects and dynamic content may change the outcome. Samples are separate HTTP observations; retained journal data is bounded and URLs are redacted.</p>
  </div>
}
