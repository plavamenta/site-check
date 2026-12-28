import { useState } from 'react'
import AnalysisState from '../shared/AnalysisState'
import { ExportButtons } from '../shared/ExportButtons'
import { astFeatureRows, uniqueASTScripts } from '../../utils/astFeatures'

const PAGE_SIZE = 15
const CATEGORIES = { dynamic_code: 'Dynamic code', decoding: 'Decoding', network: 'Network',
  loading: 'Module loading', dom: 'DOM manipulation', storage: 'Browser storage' }
const STATUS = { ok: 'Parsed', partial: 'Partial', unavailable: 'Unavailable' }

function PageControls({ current, total, onChange, label }) {
  if (total <= 1) return null
  return <div className="pagination">
    <button type="button" className="pagination-arrow pagination-prev" aria-label={'Previous ' + label + ' page'} disabled={current === 1} onClick={() => onChange(current - 1)} />
    <span className="pagination-counter">{current}/{total}</span>
    <button type="button" className="pagination-arrow pagination-next" aria-label={'Next ' + label + ' page'} disabled={current === total} onClick={() => onChange(current + 1)} />
  </div>
}

function ScriptLabel({ script }) {
  return <>{script.url || 'Inline script #' + script.index}
    <div className="data-source" title={script.sha256}>SHA-256: {script.sha256.slice(0, 12)}…</div>
    {script.references.length > 1 && <div className="data-source">{script.references.length} inventory entries share this content</div>}
  </>
}

export default function ASTAnalysis({ report, loading }) {
  const [search, setSearch] = useState('')
  const [category, setCategory] = useState('')
  const [scriptPage, setScriptPage] = useState(1)
  const [patternPage, setPatternPage] = useState(1)
  if (loading) return <AnalysisState kind="loading" progress>Parsing collected JavaScript…</AnalysisState>
  const summary = report?.ast
  if (!summary) return <AnalysisState>{report ? 'No AST analysis was available.' : 'Run script collection to analyze JavaScript syntax.'}</AnalysisState>
  const scripts = uniqueASTScripts(report.scripts)
  const needle = search.trim().toLowerCase()
  const matched = scripts.filter(script => [script.sha256, ...script.references.flatMap(ref => [ref.url, ref.index, ref.kind])]
    .some(value => String(value ?? '').toLowerCase().includes(needle)))
  const patterns = matched.flatMap(script => script.ast.observations
    .filter(obs => !category || obs.category === category).map(obs => ({ script, ...obs })))
  const scriptTotal = Math.max(1, Math.ceil(matched.length / PAGE_SIZE))
  const patternTotal = Math.max(1, Math.ceil(patterns.length / PAGE_SIZE))
  const currentScript = Math.min(scriptPage, scriptTotal)
  const currentPattern = Math.min(patternPage, patternTotal)
  const visibleScripts = matched.slice((currentScript - 1) * PAGE_SIZE, currentScript * PAGE_SIZE)
  const visiblePatterns = patterns.slice((currentPattern - 1) * PAGE_SIZE, currentPattern * PAGE_SIZE)

  return <>
    <div className="info-grid">
      <div className="info-card"><span>Unique scripts parsed</span><strong>{summary.parsed_scripts}</strong></div>
      <div className="info-card"><span>Fully parsed</span><strong>{summary.complete_scripts}</strong></div>
      <div className="info-card"><span>Partial / unavailable</span><strong>{summary.partial_scripts} / {summary.unavailable_scripts}</strong></div>
      <div className="info-card"><span>Distinct API patterns</span><strong>{summary.distinct_patterns}</strong></div>
    </div>
    {['partial', 'unavailable'].includes(summary.status) && <AnalysisState>Incomplete AST coverage. Review script collection and parse status; partial metrics are lower bounds.</AnalysisState>}
    <div className="subdomain-controls discovery-filters" style={{ flexWrap: 'wrap' }}>
      <input aria-label="Search AST scripts" placeholder="Search script URL or SHA-256…" value={search}
        onChange={event => { setSearch(event.target.value); setScriptPage(1); setPatternPage(1) }} />
      <span className="data-source">{matched.length} matching unique scripts</span>
    </div>
    <h3>Structural features</h3>
    {visibleScripts.length ? <div className="dns-table-wrapper"><table className="ast-analysis-table">
      <thead><tr><th>Script</th><th>Parse status</th><th>Nodes</th><th>Depth</th><th>Functions</th><th>Calls</th><th>Strings</th><th>Errors / missing</th></tr></thead>
      <tbody>{visibleScripts.map(script => {
        const { ast } = script
        const metrics = ast.metrics
        return <tr key={script.sha256}>
          <td><ScriptLabel script={script} /></td>
          <td>{STATUS[ast.status]}{ast.reason && <div className="data-source">{ast.reason}</div>}</td>
          {['nodes', 'max_depth', 'functions', 'calls', 'strings'].map(field => <td key={field}>{metrics?.[field] ?? '—'}</td>)}
          <td>{metrics ? metrics.error_nodes + ' / ' + metrics.missing_nodes : '—'}</td>
        </tr>
      })}</tbody>
    </table></div> : <AnalysisState>{scripts.length ? 'No matching scripts.' : 'No complete script content was available for AST analysis.'}</AnalysisState>}
    <PageControls current={currentScript} total={scriptTotal} onChange={setScriptPage} label="script features" />

    <h3>Observed API patterns</h3>
    <div className="subdomain-controls discovery-filters">
      <select aria-label="API pattern category" value={category}
        onChange={event => { setCategory(event.target.value); setPatternPage(1) }}>
        <option value="">All API categories</option>
        {Object.entries(CATEGORIES).map(([id, label]) => <option key={id} value={id}>{label}</option>)}
      </select>
      <span className="data-source">{patterns.length} matching observations</span>
    </div>
    {visiblePatterns.length ? <div className="dns-table-wrapper"><table className="ast-pattern-table">
      <thead><tr><th>Pattern</th><th>Category</th><th>Script</th><th>First line</th><th>Occurrences</th></tr></thead>
      <tbody>{visiblePatterns.map(({ script, id, label, category, first_line, occurrences }) =>
        <tr key={script.sha256 + ':' + id}><td>{label}</td><td>{CATEGORIES[category]}</td>
          <td><ScriptLabel script={script} /></td><td>{first_line}</td><td>{occurrences}</td></tr>)}</tbody>
    </table></div> : <AnalysisState>{summary.parsed_scripts ? 'No matching API patterns observed in the inspected syntax.' : 'No parsed JavaScript available.'}</AnalysisState>}
    <PageControls current={currentPattern} total={patternTotal} onChange={setPatternPage} label="API patterns" />
    <ExportButtons name={report.hostname + '-javascript-ast'} data={{ target: report.target_url, checked_at: report.api?.checked_at, summary, scripts }}
      rows={astFeatureRows(scripts)} disabled={!scripts.length} />
    <p className="data-source">Tree-sitter parses complete collected bytes without executing JavaScript. API matches are syntax observations, not proof of runtime behavior or malware. Export includes one feature row per unique SHA-256; absent patterns in incomplete parses are unknown.</p>
  </>
}
