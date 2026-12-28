import { useState } from 'react'
import AnalysisState from '../shared/AnalysisState'
import { ExportButtons } from '../shared/ExportButtons'
import { formatDateTime } from '../../utils/formatters'

const PAGE_SIZE = 15
const SCOPE_LABELS = { inline: 'Inline', same_origin: 'Same origin', cross_origin: 'Cross origin', unknown: 'Unknown' }

export default function ScriptInventory({ report, loading }) {
  const [query, setQuery] = useState('')
  const [scope, setScope] = useState('')
  const [status, setStatus] = useState('')
  const [page, setPage] = useState(1)
  if (loading) return <AnalysisState kind="loading" progress>Collecting referenced JavaScript resources…</AnalysisState>
  if (!report?.summary) return <AnalysisState>{report ? 'No script inventory could be collected.' : 'Run script collection to populate the inventory.'}</AnalysisState>
  const entries = report.scripts
  const matching = entries.filter(row => {
    if (scope && row.scope !== scope) return false
    if (status && row.status !== status) return false
    return [row.url, row.final_url, row.sha256, row.reason, row.hostname, row.kind, row.script_type, row.status, row.scope]
      .some(value => String(value || '').toLowerCase().includes(query.trim().toLowerCase()))
  })
  const totalPages = Math.max(1, Math.ceil(matching.length / PAGE_SIZE))
  const current = Math.min(page, totalPages)
  const visible = matching.slice((current - 1) * PAGE_SIZE, current * PAGE_SIZE)
  const rows = [['Script', 'Type', 'Origin', 'URL', 'Final URL', 'Occurrences', 'Bytes', 'SHA-256', 'Hash basis', 'Status', 'Reason'],
    ...entries.map(row => [row.index, row.script_type, row.scope, row.url, row.final_url, row.occurrences,
      row.size_bytes, row.sha256, row.hash_basis, row.status, row.reason])]
  return <>
    <p className="data-source">Analyzed page: {report.page_url} · {formatDateTime(report.api?.checked_at, { utc: true, compact: true })}{report.api?.cached ? ' · Cached' : ''}</p>
    <div className="subdomain-controls discovery-filters" style={{ flexWrap: 'wrap' }}>
      <input aria-label="Search scripts" placeholder="Search URL, SHA-256 or status…" value={query}
        onChange={event => { setQuery(event.target.value); setPage(1) }} />
      <select aria-label="Script origin" value={scope} onChange={event => { setScope(event.target.value); setPage(1) }}>
        <option value="">All origins</option>
        {Object.entries(SCOPE_LABELS).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
      </select>
      <select aria-label="Collection status" value={status} onChange={event => { setStatus(event.target.value); setPage(1) }}>
        <option value="">All statuses</option>
        {['collected', 'skipped', 'blocked', 'unavailable', 'truncated'].map(value => <option key={value}>{value}</option>)}
      </select>
      <span className="data-source">{matching.length} matching entries</span>
    </div>
    {visible.length ? <div className="dns-table-wrapper"><table className="script-inventory-table">
      <thead><tr><th>Script</th><th>Origin / type</th><th>Size</th><th>SHA-256</th><th>Collection status</th></tr></thead>
      <tbody>{visible.map(row => <tr key={row.index}>
        <td><span>{row.url || (row.kind === 'inline' ? 'Inline script #' + row.index : 'Unsupported reference #' + row.index)}</span>
          {row.final_url && row.final_url !== row.url && <div className="data-source">Final: {row.final_url}</div>}
          {row.occurrences > 1 && <div className="data-source">{row.occurrences} references</div>}</td>
        <td>{SCOPE_LABELS[row.scope]}<div className="data-source">{row.script_type}</div></td>
        <td>{row.size_bytes == null ? '—' : row.size_bytes.toLocaleString() + ' B'}</td>
        <td className="script-hash">{row.sha256 || '—'}{row.hash_basis && <div className="data-source">{row.hash_basis === 'inline_utf8' ? 'Inline UTF-8 text' : 'Response bytes'}</div>}</td>
        <td><strong className={'analysis-state-label analysis-label-' + (row.status === 'collected' ? 'observed' : row.status === 'blocked' ? 'blocked' : 'partial')}>{row.status}</strong>
          {row.reason && <div className="data-source">{row.reason}</div>}</td>
      </tr>)}</tbody>
    </table></div> : <AnalysisState>{entries.length ? 'No matching scripts.' : 'No executable script tags were observed in the sampled HTML.'}</AnalysisState>}
    {totalPages > 1 && <div className="pagination">
      <button type="button" className="pagination-arrow pagination-prev" aria-label="Previous script page" disabled={current === 1} onClick={() => setPage(current - 1)} />
      <span className="pagination-counter">{current}/{totalPages}</span>
      <button type="button" className="pagination-arrow pagination-next" aria-label="Next script page" disabled={current === totalPages} onClick={() => setPage(current + 1)} />
    </div>}
    <ExportButtons name={report.hostname + '-script-inventory'} data={report} rows={rows} disabled={!entries.length} />
    <p className="data-source">Hashes are content identifiers, not malware verdicts. Collected script bodies are not exported or executed.</p>
  </>
}
