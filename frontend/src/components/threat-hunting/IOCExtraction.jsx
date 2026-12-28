import { useState } from 'react'
import IOCPivotActions from './IOCPivotActions'
import AnalysisState from '../shared/AnalysisState'
import { ExportButtons } from '../shared/ExportButtons'
import { IOC_TYPES, IOC_SCOPES, IOC_CONTEXTS, iocScriptMap, indicatorKey, filterIndicators, iocExportRows } from '../../utils/iocResults'

const PAGE_SIZE = 15
const STATUS = { ok: 'Complete', partial: 'Partial', unavailable: 'Unavailable' }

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

function ScriptReferenceList({ script, sha256 }) {
  const first = script?.references[0]
  return <>
    {first ? first.url || 'Inline script #' + first.index : 'Script content'}
    <div className="data-source" title={sha256}>SHA-256: {sha256.slice(0, 12)}…</div>
    {script?.references.length > 1 && <details><summary>{script.references.length} inventory entries</summary>
      <ul className="ioc-reference-list">{script.references.map(ref =>
        <li key={ref.index}>{ref.url || 'Inline script #' + ref.index} · {ref.occurrences} reference(s)</li>)}</ul>
    </details>}
  </>
}

export default function IOCExtraction({ report, loading, onReputationSelect, initialSearch = "", onPivot }) {
  const [search, setSearch] = useState(initialSearch || '')
  const [type, setType] = useState('')
  const [scope, setScope] = useState('')
  const [redacted, setRedacted] = useState('')
  const [page, setPage] = useState(1)
  const [selectedKey, setSelectedKey] = useState(null)
  const [evidencePage, setEvidencePage] = useState(1)
  const [coveragePage, setCoveragePage] = useState(1)
  const [showCoverage, setShowCoverage] = useState(false)
  if (loading) return <AnalysisState kind="loading" progress>Extracting literal indicator candidates…</AnalysisState>
  const summary = report?.ioc
  if (!summary) return <AnalysisState>{report ? 'No indicator extraction result was available.' : 'Run script collection to extract indicator candidates.'}</AnalysisState>
  const scripts = iocScriptMap(report.scripts)
  const coverageRows = [...scripts.values()]
  const indicators = filterIndicators(summary.indicators, scripts, { search, type, scope, redacted })
  const total = Math.max(1, Math.ceil(indicators.length / PAGE_SIZE))
  const current = Math.min(page, total)
  const visible = indicators.slice((current - 1) * PAGE_SIZE, current * PAGE_SIZE)
  const selected = visible.find(item => indicatorKey(item) === selectedKey)
  const evidenceTotal = Math.max(1, Math.ceil((selected?.evidence.length ?? 0) / PAGE_SIZE))
  const currentEvidence = Math.min(evidencePage, evidenceTotal)
  const coverageTotal = Math.max(1, Math.ceil(coverageRows.length / PAGE_SIZE))
  function resetSelection() {
    setPage(1)
    setSelectedKey(null)
    setEvidencePage(1)
  }

  const reputationCandidate = selected && report.ioc_reputation?.candidates.find(item => indicatorKey(item) === indicatorKey(selected))

  return <>
    <div className="info-grid">
      <div className="info-card"><span>Distinct indicator candidates</span><strong>{summary.distinct_indicators}</strong></div>
      <div className="info-card"><span>Unique scripts inspected</span><strong>{summary.analyzed_scripts}</strong></div>
      <div className="info-card"><span>Scripts with indicators</span><strong>{summary.scripts_with_indicators}</strong></div>
      <div className="info-card"><span>Partial / unavailable</span><strong>{summary.partial_scripts} / {summary.unavailable_scripts}</strong></div>
    </div>
    {['partial', 'unavailable'].includes(summary.status) && <AnalysisState>Incomplete extraction coverage. Some script text or indicator evidence was unavailable or limited.</AnalysisState>}
    <p className="data-source">Literal references only · {summary.uncollected_references} uncollected references · no DNS, URL access or reputation lookup.</p>
    <div className="subdomain-controls discovery-filters" style={{ flexWrap: 'wrap' }}>
      <input aria-label="Search indicator candidates" placeholder="Search indicator, script URL or SHA-256…" value={search}
        onChange={event => { setSearch(event.target.value); resetSelection() }} />
      <select aria-label="Indicator type" value={type} onChange={event => { setType(event.target.value); resetSelection() }}>
        <option value="">All indicator types</option>
        {Object.entries(IOC_TYPES).map(([id, label]) => <option key={id} value={id}>{label} ({summary.type_counts[id] ?? 0})</option>)}
      </select>
      <select aria-label="Indicator address classification" value={scope} onChange={event => { setScope(event.target.value); resetSelection() }}>
        <option value="">All address categories</option>
        {Object.entries(IOC_SCOPES).map(([id, label]) => <option key={id} value={id}>{label}</option>)}
      </select>
      <label className="script-third-party-option"><input type="checkbox" checked={Boolean(redacted)}
        onChange={event => { setRedacted(event.target.checked ? 'yes' : ''); resetSelection() }} /> Redacted only</label>
      <span className="data-source">{indicators.length} matching indicator candidates</span>
    </div>
    {visible.length ? <div className="dns-table-wrapper"><table className="ioc-extraction-table">
      <thead><tr><th>Indicator (defanged)</th><th>Type</th><th>Address category</th><th>Scripts</th><th>Occurrences</th><th>Evidence</th></tr></thead>
      <tbody>{visible.map(item => <tr key={indicatorKey(item)}>
        <td><span className="ioc-value">{item.value}</span>
          {item.redacted && <div className="data-source">URL components omitted</div>}</td>
        <td>{IOC_TYPES[item.type]}</td><td>{IOC_SCOPES[item.address_scope] ?? '—'}</td>
        <td>{item.script_count}</td><td>{item.occurrences}</td>
        <td><button type="button" aria-expanded={selectedKey === indicatorKey(item)}
          onClick={() => { setSelectedKey(selectedKey === indicatorKey(item) ? null : indicatorKey(item)); setEvidencePage(1) }}>
          {selectedKey === indicatorKey(item) ? 'Hide' : 'View'}
        </button></td>
      </tr>)}</tbody>
    </table></div> : <AnalysisState>{summary.distinct_indicators ? 'No matching indicators.' : summary.analyzed_scripts
      ? 'No literal indicator candidates were observed in inspected content.' : 'No script text was available for extraction.'}</AnalysisState>}
    <Pagination current={current} total={total} onChange={next => { setPage(next); setSelectedKey(null); setEvidencePage(1) }} label="indicators" />
    {selected && <div className="ioc-evidence-detail">
      <h3>Indicator evidence</h3><p className="data-source ioc-value">{selected.value}</p>
      {reputationCandidate?.providers.length > 0 && <button type="button"
        onClick={() => onReputationSelect?.(reputationCandidate.indicator_id)}>Review reputation</button>}
      <IOCPivotActions candidate={reputationCandidate} onPivot={onPivot} />
      <div className="dns-table-wrapper"><table className="ioc-evidence-table">
        <thead><tr><th>Script</th><th>Context</th><th>First line</th><th>Occurrences</th><th>Extraction</th></tr></thead>
        <tbody>{selected.evidence.slice((currentEvidence - 1) * PAGE_SIZE, currentEvidence * PAGE_SIZE).map(ev =>
          <tr key={ev.sha256}>
            <td><ScriptReferenceList script={scripts.get(ev.sha256)} sha256={ev.sha256} /></td>
            <td>{ev.contexts.map(context => IOC_CONTEXTS[context]).join(', ')}</td>
            <td>{ev.first_line}</td><td>{ev.occurrences}</td>
            <td>{STATUS[ev.scan_status]}{ev.redacted && <div className="data-source">Components omitted</div>}</td>
          </tr>)}</tbody>
      </table></div>
      <Pagination current={currentEvidence} total={evidenceTotal} onChange={setEvidencePage} label="indicator evidence" />
    </div>}
    {coverageRows.length > 0 && <div className="ioc-evidence-detail">
      <button type="button" aria-expanded={showCoverage} onClick={() => setShowCoverage(!showCoverage)}>
        {showCoverage ? 'Hide extraction coverage' : 'View extraction coverage'}
      </button>
      {showCoverage && <>
        <div className="dns-table-wrapper"><table className="ioc-evidence-table">
          <thead><tr><th>Script</th><th>Status</th><th>Indicator candidates</th></tr></thead>
          <tbody>{coverageRows.slice((coveragePage - 1) * PAGE_SIZE, coveragePage * PAGE_SIZE).map(script => <tr key={script.sha256}>
            <td><ScriptReferenceList script={script} sha256={script.sha256} /></td>
            <td>{STATUS[script.scan.status]}{script.scan.reason && <div className="data-source">{script.scan.reason}</div>}</td>
            <td>{script.scan.status === 'unavailable' ? '—' : script.scan.indicators.length}</td>
          </tr>)}</tbody>
        </table></div>
        <Pagination current={coveragePage} total={coverageTotal} onChange={setCoveragePage} label="extraction coverage" />
      </>}
    </div>}
    <ExportButtons name={report.hostname + '-extracted-indicators'}
      data={{ target: report.target_url, checked_at: report.api?.checked_at, summary,
        scripts: coverageRows.map(({ sha256, references, scan }) => ({ sha256, references, status: scan.status, reason: scan.reason })) }}
      rows={iocExportRows(summary, scripts)} disabled={!summary.distinct_indicators} />
    <p className="data-source">URLs are defanged; credentials, queries, fragments and complex or token-like paths are omitted. Hash-like values require an explicit algorithm label. Literal extraction can include comments and legitimate resources, and can miss constructed or encoded endpoints. No candidate is a confirmed IOC.</p>
  </>
}
