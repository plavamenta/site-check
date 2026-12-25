import AnalysisState from '../shared/AnalysisState'
const statuses = { observed: 'Observed', not_observed: 'Not observed', review: 'Review' }
const statusClass = value => value === 'review' ? 'web-review' : 'web-unknown'
const values = fields => fields?.length ? fields.join(' · ') : '—'

export default function ResponsePolicies({ report, loading }) {
  if (!report) return <AnalysisState kind={loading ? "loading" : "empty"}>{loading ? 'Retrieving response policies…' : 'No response policy results available.'}</AnalysisState>
  const cache = report.cache_control
  return <>
    <p className="panel-description">Cache and browser isolation policies from the sampled HTTP response. Missing optional policies are not automatically security findings.</p>
    <h4>Cache-Control</h4>
    <p><span className={statusClass(cache.status)}>{statuses[cache.status]}</span>{' · '}<span className="web-cors-value">{values(cache.values)}</span></p>
    {cache.directives.length > 0 && <div className="web-policy-directives">
      {cache.directives.map(d => <code key={d.name}>{d.name}{d.value != null ? '=' + d.value : ''}</code>)}
    </div>}
    {cache.notes.length > 0 && <ul className="web-header-findings">{cache.notes.map(note => <li key={note}>{note}</li>)}</ul>}
    {cache.issues.length > 0 && <ul className="web-header-findings web-review">{cache.issues.map(issue => <li key={issue}>{issue}</li>)}</ul>}
    <p className="data-source">Age: {values(cache.age)} · Expires: {values(cache.expires)} · Vary: {values(cache.vary)} · Set-Cookie: {cache.set_cookie_observed ? 'Observed' : 'Not observed'}</p>
    <h4>Cross-origin policies</h4>
    <div className="sitecheck-compact-table"><table>
      <thead><tr><th>Header</th><th>Status</th><th>Value</th><th>Assessment</th></tr></thead>
      <tbody>{report.cross_origin.map(row => <tr key={row.header}>
        <td>{row.header}</td><td className={statusClass(row.status)}>{statuses[row.status]}</td>
        <td className="web-cors-value">{values(row.values)}</td><td>{row.detail}</td>
      </tr>)}</tbody>
    </table></div>
    <p className="data-source">{report.isolation_candidate
      ? 'HTTPS and enforced COOP/COEP are consistent with cross-origin isolation prerequisites. Runtime isolation is not verified.'
      : 'Isolation prerequisites were not established from the sampled HTTPS and enforced COOP/COEP headers. Isolation is not required for every application.'}</p>
  </>
}
