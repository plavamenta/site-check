import { useState } from 'react'
import AnalysisState from '../shared/AnalysisState'
import { ExportButtons } from '../shared/ExportButtons'
import { FINDING_SOURCES, REVIEW_PRIORITIES, filterFindingGroups, threatFindingEvidence, threatFindingRows } from '../../utils/threatFindings'
import { openPanel } from '../../utils/openPanel'

const PAGE_SIZE = 12
const COVERAGE = { ok: 'Complete', partial: 'Partial', unavailable: 'Unavailable' }
const VIEWS = {
  evidence: 'Scripts with evidence', matches: 'YARA rule matches', observations: 'Observations only',
  incomplete: 'Incomplete coverage', without: 'Completed · no observations', all: 'All collected content'
}

function Pagination({ current, total, onChange, label }) {
  if (total <= 1) return null
  return <div className="pagination">
    <button type="button" className="pagination-arrow pagination-prev" aria-label={'Previous ' + label + ' page'}
      disabled={current === 1} onClick={() => onChange(current - 1)} />
    <span className="pagination-counter">{current}/{total}</span>
    <button type="button" className="pagination-arrow pagination-next" aria-label={'Next ' + label + ' page'}
      disabled={current === total} onClick={() => onChange(current + 1)} />
  </div>
}

function ScriptIdentity({ group }) {
  const ref = group.references[0]
  return <>{ref.url || 'Inline script #' + ref.index}
    <div className="data-source" title={group.sha256}>SHA-256: {group.sha256.slice(0, 12)}…</div>
    <div className="data-source">{group.references.reduce((count, item) => count + item.occurrences, 0)} reference(s) · {group.size_bytes.toLocaleString()} bytes</div>
  </>
}

function Coverage({ group }) {
  return <div className="threat-finding-coverage">
    {Object.entries(FINDING_SOURCES).map(([source, { label }]) => {
      const status = group.coverage[source]
      return <span key={source} className={'analysis-state-label analysis-label-' + (status === 'ok' ? 'observed' : status)}>
        {label}: {COVERAGE[status]}
      </span>
    })}
  </div>
}

function ReviewPriority({ value }) {
  return <span className={'sitecheck-pill sitecheck-' + (value === 'medium' || value === 'high' ? 'warning' : 'info')}>
    {value === 'unspecified' ? 'Unspecified' : value.charAt(0).toUpperCase() + value.slice(1)}
  </span>
}

export default function ThreatFindings({ report, loading, onIOCSelect }) {
  const [search, setSearch] = useState('')
  const [view, setView] = useState('evidence')
  const [source, setSource] = useState('')
  const [priority, setPriority] = useState('')
  const [page, setPage] = useState(1)
  const [selectedHash, setSelectedHash] = useState(null)
  const [detailPage, setDetailPage] = useState(1)
  if (loading) return <AnalysisState kind="loading" progress>Correlating script evidence by SHA-256…</AnalysisState>
  const summary = report?.threat_findings
  if (!summary) return <AnalysisState>{report ? 'No consolidated findings are available.' : 'Run script collection to consolidate static evidence.'}</AnalysisState>
  const groups = filterFindingGroups(summary.scripts, { search, view, source, priority })
  const total = Math.max(1, Math.ceil(groups.length / PAGE_SIZE))
  const current = Math.min(page, total)
  const visible = groups.slice((current - 1) * PAGE_SIZE, current * PAGE_SIZE)
  const selected = visible.find(group => group.sha256 === selectedHash)
  const detailTotal = Math.max(1, Math.ceil((selected?.matchingFindings.length ?? 0) / PAGE_SIZE))
  const currentDetail = Math.min(detailPage, detailTotal)
  function resetSelection() {
    setPage(1)
    setSelectedHash(null)
    setDetailPage(1)
  }
  return <>
    <div className="info-grid">
      <div className="info-card"><span>Unique script contents</span><strong>{summary.unique_scripts}</strong></div>
      <div className="info-card"><span>Scripts with YARA matches</span><strong>{summary.scripts_with_rule_matches}</strong></div>
      <div className="info-card"><span>Observations only</span><strong>{summary.scripts_with_only_observations}</strong></div>
      <div className="info-card"><span>Incomplete script coverage</span><strong>{summary.incomplete_scripts}</strong></div>
    </div>
    <p className="data-source">{summary.finding_records} evidence records across {summary.scripts_with_findings} unique scripts · {summary.multi_source_scripts} scripts with evidence from multiple methods · {summary.uncollected_references} uncollected references.</p>
    {['partial', 'unavailable'].includes(summary.status) && <AnalysisState>Incomplete coverage. Lack of observations or rule matches cannot establish that a script is safe.</AnalysisState>}
    <div className="subdomain-controls discovery-filters" style={{ flexWrap: 'wrap' }}>
      <input aria-label="Search threat findings" placeholder="Search script, hash, rule or host…" value={search}
        onChange={event => { setSearch(event.target.value); resetSelection() }} />
      <select aria-label="Threat findings view" value={view} onChange={event => { setView(event.target.value); resetSelection() }}>
        {Object.entries(VIEWS).map(([id, label]) => <option key={id} value={id}>{label}</option>)}
      </select>
      <select aria-label="Threat findings source" value={source} onChange={event => { setSource(event.target.value); resetSelection() }}>
        <option value="">All evidence sources</option>
        {Object.entries(FINDING_SOURCES).map(([id, item]) => <option key={id} value={id}>{item.label}</option>)}
      </select>
      <select aria-label="Threat finding review priority" value={priority} onChange={event => { setPriority(event.target.value); resetSelection() }}>
        <option value="">All review priorities</option>
        {REVIEW_PRIORITIES.map(value => <option key={value} value={value}>{value}</option>)}
      </select>
      <span className="data-source">{groups.length} matching unique scripts</span>
    </div>
    {visible.length ? <div className="dns-table-wrapper"><table className="threat-finding-group-table">
      <thead><tr><th>Script</th><th>Evidence</th><th>Source coverage</th><th>Details</th></tr></thead>
      <tbody>{visible.map(group => <tr key={group.sha256}>
        <td><ScriptIdentity group={group} /></td>
        <td>{group.has_rule_matches ? 'YARA rule match' : group.findings.length ? 'Static observations' :
          group.coverage_status === 'ok' ? 'No observations' : 'No recorded observations'}
          <div className="data-source">{group.matchingFindings.length} / {group.findings.length} evidence records · {group.sources_with_findings.length} source(s)</div></td>
        <td><Coverage group={group} /></td>
        <td><button type="button" aria-expanded={selectedHash === group.sha256}
          onClick={() => { setSelectedHash(selectedHash === group.sha256 ? null : group.sha256); setDetailPage(1) }}>
          {selectedHash === group.sha256 ? 'Hide' : 'Review'}
        </button></td>
      </tr>)}</tbody>
    </table></div> : <AnalysisState>{summary.unique_scripts ? 'No scripts match the selected filters.' : 'No complete script content was available for correlation.'}</AnalysisState>}
    <Pagination current={current} total={total} onChange={next => { setPage(next); setSelectedHash(null); setDetailPage(1) }} label="script groups" />
    {selected && <div className="threat-finding-detail">
      <h3>Script evidence</h3>
      <p className="data-source threat-finding-hash">SHA-256: {selected.sha256}</p>
      <button type="button" onClick={() => onIOCSelect?.(selected.sha256)}>Review extracted indicators for this script</button>
      <details><summary>{selected.references.length} inventory entries for this content</summary>
        <ul className="threat-finding-aliases">{selected.references.map(ref =>
          <li key={ref.index}>{ref.url || 'Inline script #' + ref.index} · {ref.scope.replaceAll('_', ' ')} · {ref.occurrences} reference(s)</li>)}</ul>
      </details>
      {selected.matchingFindings.length ? <div className="dns-table-wrapper"><table className="threat-finding-evidence-table">
        <thead><tr><th>Source / rule</th><th>Classification</th><th>Review priority / confidence</th><th>Evidence</th></tr></thead>
        <tbody>{selected.matchingFindings.slice((currentDetail - 1) * PAGE_SIZE, currentDetail * PAGE_SIZE).map(item =>
          <tr key={item.id}>
            <td>{item.title}
              <div className="data-source">{item.source !== 'local_network' ? item.rule_id : item.category}</div>
              {item.rule_author && <div className="data-source">Author: {item.rule_author}{item.rule_category ? ' · ' + item.rule_category : ''}{item.rule_license ? ' · ' + item.rule_license : ''}</div>}
              {item.rule_reference && <div className="data-source ioc-value">{item.rule_reference}</div>}
              {item.rule_license_url && <div className="data-source ioc-value">{item.rule_license_url}</div>}
              <button type="button" className="threat-source-link" onClick={() => openPanel(FINDING_SOURCES[item.source].panel)}>
                {FINDING_SOURCES[item.source].label} details
              </button>
            </td>
            <td>{item.classification}
              {item.source_status !== 'ok' && <div className="data-source">Source coverage: {COVERAGE[item.source_status]}</div>}</td>
            <td><ReviewPriority value={item.review_priority} /><div className="data-source">{item.confidence}</div></td>
            <td>{threatFindingEvidence(item)}<div className="data-source">{item.description}</div></td>
          </tr>)}</tbody>
      </table></div> : <AnalysisState>{selected.coverage_status === 'ok' ? 'No observations recorded in completed checks.' : 'No observations recorded in available evidence; coverage is incomplete.'}</AnalysisState>}
      <Pagination current={currentDetail} total={detailTotal} onChange={setDetailPage} label="script evidence" />
    </div>}
    <ExportButtons name={report.hostname + '-threat-findings'}
      data={{ target: report.target_url, checked_at: report.api?.checked_at, ruleset_sha256: report.yara?.ruleset?.ruleset_sha256 ?? null, ...summary }}
      rows={threatFindingRows(summary)} disabled={!summary.unique_scripts} />
    <p className="data-source">Evidence is grouped by SHA-256, not combined into a malware score. Methods can overlap; review priority and confidence from YARA are rule metadata, while other observations are informational. Exports include all collected groups, independent of filters.</p>
  </>
}
