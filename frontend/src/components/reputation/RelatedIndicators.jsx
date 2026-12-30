import DocLink from '../shared/DocLink'
import AnalysisState from '../shared/AnalysisState'
import { useState, useSyncExternalStore } from 'react'
import { collectRelatedIndicators, formatEvidenceDate, evidenceAge } from '../../utils/reputationEvidence'

import { collectedSnapshot, subscribeCollected, collectedRevision } from '../../utils/collectedEvidence'

const PAGE_SIZE = 15

export default function RelatedIndicators({ reports, domain }) {
  const [expanded, setExpanded] = useState(false)
  const [type, setType] = useState('')
  const [category, setCategory] = useState('')
  const [age, setAge] = useState('')
  const [correlated, setCorrelated] = useState(false)
  useSyncExternalStore(subscribeCollected, collectedRevision, collectedRevision)
  const [provider, setProvider] = useState('')
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(1)
  const collected = collectedSnapshot(domain).results
  const manual = collected.filter(row => row.base_key === 'threat-hunting:ioc-reputation')
  const history = collected.filter(row => row.tab === 'reputation')
  const rows = collectRelatedIndicators({ ...reports, manual, history })
  const timeline = rows.flatMap(row => row.evidence.filter(item => item.flagged).map(item => ({ ...item, indicator: row.indicator, type: row.type })))
    .sort((a, b) => (b.at || '').localeCompare(a.at || ''))
  const [timelineLimit, setTimelineLimit] = useState(10)
  const sources = [...new Set(rows.flatMap(row => row.sources))].sort()
  const matching = rows.filter(row => {
    if (provider && !row.sources.includes(provider)) return false
    if (type && row.type !== type) return false
    if (category && !(category === 'Unclassified' ? row.flaggedProviders.length && !row.categories.length : row.categories.includes(category))) return false
    if (age && (!row.flaggedProviders.length || evidenceAge(row.lastFlagged).bucket !== age)) return false
    if (correlated && row.sources.length < 2) return false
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
        <h4>Provider Correlation</h4>
        <p className="panel-description">
          Compare provider evidence by indicator type. Multiple sources are not necessarily independent detections; related hosts, historical listings and redacted URLs do not establish compromise.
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
            <select aria-label="IOC type" value={type} onChange={e => { setType(e.target.value); setPage(1) }}>
              <option value="">All IOC types</option>{['Domain', 'URL', 'IP', 'IP:Port', 'Hash'].map(t => <option key={t}>{t}</option>)}
            </select>
            <select aria-label="Threat category" value={category} onChange={e => { setCategory(e.target.value); setPage(1) }}>
              <option value="">All threat categories</option>{['Phishing', 'Malware', 'C2', 'Other', 'Unclassified'].map(t => <option key={t}>{t}</option>)}
            </select>
            <select aria-label="Evidence age" value={age} onChange={e => { setAge(e.target.value); setPage(1) }}>
              <option value="">Any evidence age</option><option value="recent">0–7 days</option><option value="older">8–30 days</option><option value="historical">Over 30 days</option><option value="unknown">Unknown</option>
            </select>
            <label><input type="checkbox" checked={correlated} onChange={e => { setCorrelated(e.target.checked); setPage(1) }} /> Multiple providers</label>
            <span className="data-source">{matching.length} unique matching indicators</span>
          </div>
          <div className="dns-table-wrapper">
            <table className="rep-ioc-table">
              <thead><tr><th>Indicator (defanged)</th><th>Type / category</th><th>Provider correlation</th><th>Last flagged evidence</th><th>Source / evidence (UTC)</th></tr></thead>
              <tbody>{visible.map(row => {
                const evidence = provider ? row.evidence.filter(item => item.source === provider) : row.evidence
                return <tr key={row.type + ':' + row.indicator}>
                  <td className="rep-indicator">{row.indicator}</td><td>{row.type}<div className="data-source">{row.categories.join(' · ') || 'Unclassified'}</div></td>
                  <td>{row.sources.join(' · ')}<div className="data-source">{row.directProviders.length >= 2 ? 'Multiple direct reports' : row.sources.length >= 2 ? 'Related observations' : 'Single provider'}{row.flaggedProviders.length ? ' · ' + row.flaggedProviders.length + ' with flagged evidence' : ''}</div></td>
                  <td>{formatEvidenceDate(row.lastFlagged)}<div className="data-source">{row.flaggedProviders.length ? evidenceAge(row.lastFlagged).label : 'No flagged evidence'}</div></td>
                  <td>{evidence.slice(0, 6).map(item => (
                    <div className="rep-evidence" key={item.source + item.detail + item.at + item.relation}>
                      <strong>{item.source}</strong>
                      <div className={item.flagged ? 'rep-suspicious' : 'data-source'}>{item.detail}</div>
                      <small>{formatEvidenceDate(item.at)} · {item.relation}{item.categories.length ? " · " + item.categories.join(", ") : ""}</small>
                    </div>
                  ))}{evidence.length > 6 && <small className="data-source">Additional flagged events in timeline.</small>}</td>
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
        <h4>Reputation timeline</h4>
        <p className="panel-description">Flagged observations retained during this investigation, newest known event first. Analysis, listing and last-seen times are not necessarily the first detection or current status.</p>
        {timeline.length ? <div className="dns-table-wrapper"><table className="rep-ioc-table">
          <thead><tr><th>Event time (UTC)</th><th>Indicator</th><th>Provider / event</th><th>Age</th></tr></thead>
          <tbody>{timeline.slice(0, timelineLimit).map((event, i) => <tr key={i}>
            <td>{formatEvidenceDate(event.at)}</td><td className="rep-indicator">{event.indicator}<div className="data-source">{event.type}</div></td>
            <td>{event.source}<div>{event.detail}</div><div className="data-source">{event.relation}</div></td><td>{evidenceAge(event.at).label}</td>
          </tr>)}</tbody>
        </table>{timelineLimit < timeline.length && <button type="button" onClick={() => setTimelineLimit(n => n + 10)}>Show more events</button>}</div> : <AnalysisState>No flagged events in the collected reports.</AnalysisState>}
        <p className="data-source">Hash results are included from manual VirusTotal IOC lookups in Script Threat Hunting during this investigation. Categories use provider labels only; no label is not a clean verdict.</p>
        <p className="data-source">No additional provider requests are made. URL queries, fragments and credentials are omitted; displayed indicators are non-clickable. Evidence types and confidence remain provider-specific.</p>
      </div>}
    </section>
  )
}
