import { useState } from 'react'
import AnalysisState from '../shared/AnalysisState'
import { ExportButtons } from '../shared/ExportButtons'

const PAGE_SIZE = 15
const CATEGORY = {
  local_hostname: 'Local hostname', loopback: 'Loopback', link_local: 'Link-local',
  unspecified: 'Unspecified address', private_ipv4: 'Private IPv4',
  private_ipv6: 'Private IPv6 (ULA)', shared_ipv4: 'Shared IPv4 (CGNAT)'
}

export default function LocalNetworkReferences({ report, loading }) {
  const [search, setSearch] = useState('')
  const [category, setCategory] = useState('')
  const [page, setPage] = useState(1)
  if (loading) return <AnalysisState kind="loading" progress>Inspecting collected script text…</AnalysisState>
  const summary = report?.local_network
  if (!summary) return <AnalysisState>{report ? 'No local-network scan was available.' : 'Run script collection to check for local-network references.'}</AnalysisState>

  const rows = report.scripts.flatMap(script => (script.local_network?.references || []).map(ref => ({
    ...ref, scriptIndex: script.index, scriptURL: script.url,
    scriptSHA: script.sha256
  })))
  const needle = search.trim().toLowerCase()
  const matched = rows.filter(row => (!category || category === row.category) && [
    row.host, row.scheme, row.port, row.scriptURL, row.scriptSHA, row.scriptIndex
  ].some(value => String(value ?? '').toLowerCase().includes(needle)))
  const total = Math.max(1, Math.ceil(matched.length / PAGE_SIZE))
  const current = Math.min(page, total)
  const visible = matched.slice((current - 1) * PAGE_SIZE, current * PAGE_SIZE)
  const exportRows = [['Host', 'Category', 'Protocol', 'Port', 'Reference type', 'Script', 'Script URL', 'SHA-256', 'First line', 'Occurrences'],
    ...rows.map(row => [row.host, CATEGORY[row.category], row.scheme, row.port, row.kind, row.scriptIndex,
      row.scriptURL, row.scriptSHA, row.first_line, row.occurrences])]
  return <>
    <div className="info-grid">
      <div className="info-card"><span>Unique scripts inspected</span><strong>{summary.analyzed_scripts}</strong></div>
      <div className="info-card"><span>Scripts containing references</span><strong>{summary.scripts_with_references}</strong></div>
      <div className="info-card"><span>Distinct local hosts</span><strong>{summary.distinct_hosts}</strong></div>
    </div>
    {summary.status === 'partial' && <AnalysisState>Incomplete coverage: some scripts or literal references could not be fully inspected.</AnalysisState>}
    <div className="subdomain-controls discovery-filters" style={{ flexWrap: 'wrap' }}>
      <input aria-label="Search local network references" placeholder="Search host, port or script…" value={search}
        onChange={event => { setSearch(event.target.value); setPage(1) }} />
      <select aria-label="Local network category" value={category} onChange={event => { setCategory(event.target.value); setPage(1) }}>
        <option value="">All address categories</option>
        {Object.entries(CATEGORY).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
      </select>
      <span className="data-source">{matched.length} matching references</span>
    </div>
    {visible.length ? <div className="dns-table-wrapper"><table className="local-network-reference-table">
      <thead><tr><th>Host</th><th>Category</th><th>Protocol / port</th><th>Script</th><th>Evidence</th></tr></thead>
      <tbody>{visible.map(row => <tr key={JSON.stringify([row.scriptIndex, row.host, row.scheme, row.port, row.kind])}>
        <td>{row.host}</td><td>{CATEGORY[row.category]}</td>
        <td>{(row.scheme || (row.kind === 'url' ? 'Relative' : '—')).toUpperCase()} / {row.port ?? '—'}</td>
        <td>{row.scriptURL || 'Inline script #' + row.scriptIndex}
          {row.scriptSHA && <div className="data-source" title={row.scriptSHA}>SHA-256: {row.scriptSHA.slice(0, 12)}…</div>}</td>
        <td>{row.kind === 'url' ? 'URL reference' : 'String literal'}
          <div className="data-source">Line {row.first_line} · {row.occurrences} occurrence(s)</div></td>
      </tr>)}</tbody>
    </table></div> : <AnalysisState>{rows.length ? 'No matching references.' : summary.analyzed_scripts ? 'No explicit local-network references observed in the inspected scripts.' : 'No complete script bodies were available for inspection.'}</AnalysisState>}
    {total > 1 && <div className="pagination">
      <button type="button" className="pagination-arrow pagination-prev" aria-label="Previous reference page" disabled={current === 1} onClick={() => setPage(current - 1)} />
      <span className="pagination-counter">{current}/{total}</span>
      <button type="button" className="pagination-arrow pagination-next" aria-label="Next reference page" disabled={current === total} onClick={() => setPage(current + 1)} />
    </div>}
    <ExportButtons name={report.hostname + '-local-network-references'} data={{ target: report.target_url, checked_at: report.api?.checked_at, summary, references: rows }}
      rows={exportRows} disabled={!rows.length} />
    <p className="data-source">Literal references only. This reference scan initiates no DNS lookups or network requests. Results do not establish actual connections, permissions or malicious intent.</p>
  </>
}
