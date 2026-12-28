import DocLink from '../shared/DocLink'
import AnalysisState from '../shared/AnalysisState'
import { useState } from 'react'
import { collectRelatedIndicators, formatEvidenceDate } from '../../utils/reputationEvidence'

const PAGE_SIZE = 15

export default function RelatedIndicators({ reports }) {
  const [expanded, setExpanded] = useState(false)
  const [provider, setProvider] = useState('')
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(1)
  const rows = collectRelatedIndicators(reports)
  const sources = [...new Set(rows.flatMap(row => row.sources))].sort()
  const matching = rows.filter(row => {
    if (provider && !row.sources.includes(provider)) return false
    const needle = search.trim().toLowerCase().replaceAll('[.]', '.').replace(/^https?:/, scheme => scheme.replace('http', 'hxxp'))
    return !needle || row.indicator.toLowerCase().replaceAll('[.]', '.').includes(needle) ||
      row.sources.some(source => source.toLowerCase().includes(needle)) ||
      row.evidence.some(entry => entry.detail.toLowerCase().includes(needle))
  })
  const totalPages = Math.max(1, Math.ceil(matching.length / PAGE_SIZE))
  const current = Math.min(page, totalPages)
  const visible = matching.slice((current - 1) * PAGE_SIZE, current * PAGE_SIZE)
  return (
    <section className="panel rep-provider rep-related"><DocLink anchor="related-indicators" />
      <button className="rep-panel-toggle" type="button" aria-expanded={expanded}
        aria-controls="related-indicators" onClick={() => setExpanded(!expanded)}>
        <span>Related Indicators</span><span>{expanded ? '−' : '+'}</span>
      </button>
      {expanded && <div id="related-indicators">
        <p className="panel-description">
          Indicators observed in collected provider reports. A shared IP or historical reference is not proof of compromise or common ownership.
        </p>
        {!rows.length ? <AnalysisState>No indicator evidence collected yet.</AnalysisState> : <>
          <div className="rep-actions">
            <input aria-label="Search related indicators" placeholder="Search indicators…" value={search}
              onChange={event => { setSearch(event.target.value); setPage(1) }} />
            <select aria-label="Related indicator provider" value={provider}
              onChange={event => { setProvider(event.target.value); setPage(1) }}>
              <option value="">All providers</option>
              {provider && !sources.includes(provider) && <option value={provider}>{provider}</option>}
              {sources.map(source => <option key={source} value={source}>{source}</option>)}
            </select>
            <span className="data-source">{matching.length} unique matching indicators</span>
          </div>
          <div className="dns-table-wrapper">
            <table className="rep-ioc-table">
              <thead><tr><th>Indicator (defanged)</th><th>Type</th><th>Source / evidence and event time (UTC)</th></tr></thead>
              <tbody>{visible.map(row => {
                const evidence = provider ? row.evidence.filter(item => item.source === provider) : row.evidence
                return <tr key={row.type + ':' + row.indicator}>
                  <td className="rep-indicator">{row.indicator}</td><td>{row.type}</td>
                  <td>{evidence.map(item => (
                    <div className="rep-evidence" key={item.source + item.detail}>
                      <strong>{item.source}</strong>
                      <div className={item.flagged ? 'rep-suspicious' : 'data-source'}>{item.detail}</div>
                      <small>{formatEvidenceDate(item.at)}</small>
                    </div>
                  ))}</td>
                </tr>
              })}</tbody>
            </table>
          </div>
          {!matching.length && <AnalysisState>No matching indicators.</AnalysisState>}
          {totalPages > 1 && <div className="pagination">
            <button className="pagination-arrow pagination-prev" type="button" aria-label="Previous indicator page"
              disabled={current === 1} onClick={() => setPage(current - 1)} />
            <span className="pagination-counter">{current}/{totalPages}</span>
            <button className="pagination-arrow pagination-next" type="button" aria-label="Next indicator page"
              disabled={current === totalPages} onClick={() => setPage(current + 1)} />
          </div>}
        </>}
        <p className="data-source">No additional provider requests are made. URL queries, fragments and credentials are omitted; displayed indicators are non-clickable. Evidence types and confidence remain provider-specific.</p>
      </div>}
    </section>
  )
}
