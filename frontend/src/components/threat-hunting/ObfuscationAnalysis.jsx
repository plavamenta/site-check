import { useState } from 'react'
import AnalysisState from '../shared/AnalysisState'
import { ExportButtons } from '../shared/ExportButtons'
import { OBFUSCATION_METRICS, obfuscationFeatureRows, uniqueObfuscationScripts } from '../../utils/obfuscationFeatures'

const PAGE_SIZE = 15
const CATEGORIES = { layout: 'Layout / minification', strings: 'String characteristics',
  encoding: 'Encoding patterns', structure: 'Syntax patterns' }
const STATUS = { ok: 'Analyzed', partial: 'Partial', unavailable: 'Unavailable' }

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

function ScriptIdentity({ script }) {
  return <>{script.url || 'Inline script #' + script.index}
    <div className="data-source" title={script.sha256}>SHA-256: {script.sha256.slice(0, 12)}…</div>
    {script.references.length > 1 && <div className="data-source">{script.references.length} inventory entries share this content</div>}
  </>
}

function formatMetric(key, value) {
  if (value == null) return '—'
  if (key === 'short_identifier_ratio') return (100 * value).toFixed(1) + '%'
  if (key.endsWith('entropy')) return Number(value).toFixed(2) + ' bits/byte'
  return String(value)
}

export default function ObfuscationAnalysis({ report, loading }) {
  const [search, setSearch] = useState('')
  const [category, setCategory] = useState('')
  const [scriptPage, setScriptPage] = useState(1)
  const [indicatorPage, setIndicatorPage] = useState(1)
  const [selectedHash, setSelectedHash] = useState(null)
  if (loading) return <AnalysisState kind="loading" progress>Extracting obfuscation-related features…</AnalysisState>
  const summary = report?.obfuscation
  if (!summary) return <AnalysisState>{report ? 'No obfuscation analysis was available.' : 'Run script collection to analyze obfuscation-related characteristics.'}</AnalysisState>
  const scripts = uniqueObfuscationScripts(report.scripts)
  const needle = search.trim().toLowerCase()
  const matching = scripts.filter(script => [script.sha256, ...script.references.flatMap(ref => [ref.url, ref.index, ref.kind])]
    .some(value => String(value ?? '').toLowerCase().includes(needle)))
  const indicators = matching.flatMap(script => script.obfuscation.indicators
    .filter(indicator => !category || category === indicator.category).map(indicator => ({ script, ...indicator })))
  const scriptTotal = Math.max(1, Math.ceil(matching.length / PAGE_SIZE))
  const indicatorTotal = Math.max(1, Math.ceil(indicators.length / PAGE_SIZE))
  const currentScript = Math.min(scriptPage, scriptTotal)
  const currentIndicator = Math.min(indicatorPage, indicatorTotal)
  const selected = matching.find(script => script.sha256 === selectedHash)
  const mainFields = ['source_entropy', 'max_literal_entropy', 'long_strings', 'base64_like_strings', 'hex_like_strings']

  return <>
    <div className="info-grid">
      <div className="info-card"><span>Unique scripts analyzed</span><strong>{summary.analyzed_scripts}</strong></div>
      <div className="info-card"><span>Scripts with indicators</span><strong>{summary.scripts_with_indicators}</strong></div>
      <div className="info-card"><span>Distinct indicator types</span><strong>{summary.distinct_indicators}</strong></div>
      <div className="info-card"><span>Partial / unavailable</span><strong>{summary.partial_scripts} / {summary.unavailable_scripts}</strong></div>
    </div>
    {['partial', 'unavailable'].includes(summary.status) && <AnalysisState>Incomplete coverage. Some script content or syntax could not be inspected. Partial metrics are not complete feature vectors.</AnalysisState>}
    <div className="subdomain-controls discovery-filters" style={{ flexWrap: 'wrap' }}>
      <input aria-label="Search obfuscation scripts" placeholder="Search script URL or SHA-256…" value={search}
        onChange={event => { setSearch(event.target.value); setScriptPage(1); setIndicatorPage(1); setSelectedHash(null) }} />
      <span className="data-source">{matching.length} matching unique scripts</span>
    </div>
    <h3>Script characteristics</h3>
    {matching.length ? <div className="dns-table-wrapper"><table className="obfuscation-script-table">
      <thead><tr><th>Script</th><th>Analysis</th><th>Source entropy</th><th>Max literal entropy</th><th>Long literals</th>
        <th>Base64-like</th><th>Hex-like</th><th>Indicators</th><th>Features</th></tr></thead>
      <tbody>{matching.slice((currentScript - 1) * PAGE_SIZE, currentScript * PAGE_SIZE).map(script => {
        const scan = script.obfuscation
        return <tr key={script.sha256}>
          <td><ScriptIdentity script={script} /></td>
          <td>{STATUS[scan.status]}{scan.reason && <div className="data-source">{scan.reason}</div>}</td>
          {mainFields.map(key => <td key={key}>{formatMetric(key, scan.metrics?.[key])}</td>)}
          <td>{scan.metrics ? scan.indicators.length : '—'}</td>
          <td><button type="button" aria-expanded={selectedHash === script.sha256} disabled={!scan.metrics}
            onClick={() => setSelectedHash(selectedHash === script.sha256 ? null : script.sha256)}>
            {selectedHash === script.sha256 ? 'Hide' : 'View'}
          </button></td>
        </tr>
      })}</tbody>
    </table></div> : <AnalysisState>{scripts.length ? 'No matching scripts.' : 'No complete script content was available for analysis.'}</AnalysisState>}
    <Pagination current={currentScript} total={scriptTotal} onChange={setScriptPage} label="script characteristics" />
    {selected?.obfuscation.metrics && <div className="obfuscation-feature-detail">
      <h3>Feature vector</h3><div className="data-source"><ScriptIdentity script={selected} /></div>
      <div className="info-grid">{OBFUSCATION_METRICS.map(([key, label]) => <div className="info-card" key={key}>
        <span>{label}</span><strong>{formatMetric(key, selected.obfuscation.metrics[key])}</strong>
      </div>)}</div>
    </div>}
    <h3>Obfuscation-related indicators</h3>
    <div className="subdomain-controls discovery-filters">
      <select aria-label="Obfuscation indicator category" value={category}
        onChange={event => { setCategory(event.target.value); setIndicatorPage(1) }}>
        <option value="">All categories</option>
        {Object.entries(CATEGORIES).map(([id, label]) => <option key={id} value={id}>{label}</option>)}
      </select>
      <span className="data-source">{indicators.length} matching indicators</span>
    </div>
    {indicators.length ? <div className="dns-table-wrapper"><table className="obfuscation-indicator-table">
      <thead><tr><th>Indicator / criterion</th><th>Category</th><th>Script</th><th>First line</th><th>Occurrences</th></tr></thead>
      <tbody>{indicators.slice((currentIndicator - 1) * PAGE_SIZE, currentIndicator * PAGE_SIZE)
        .map(({ script, id, label, criterion, category, first_line, occurrences }) =>
          <tr key={script.sha256 + ':' + id}>
            <td>{label}<div className="data-source">{criterion}</div></td>
            <td>{CATEGORIES[category]}</td><td><ScriptIdentity script={script} /></td>
            <td>{first_line}</td><td>{occurrences}</td>
          </tr>)}</tbody>
    </table></div> : <AnalysisState>{summary.analyzed_scripts ? 'No matching indicators in inspected content.' : 'No analyzed JavaScript available.'}</AnalysisState>}
    <Pagination current={currentIndicator} total={indicatorTotal} onChange={setIndicatorPage} label="indicators" />
    <ExportButtons name={report.hostname + '-obfuscation-features'}
      data={{ schema_version: summary.schema_version, target: report.target_url, checked_at: report.api?.checked_at, summary, scripts }}
      rows={obfuscationFeatureRows(scripts)} disabled={!scripts.length} />
    <p className="data-source">Heuristic characteristics only. Minified libraries, hashes, embedded assets and legitimate code can match. No decoded payloads, runtime behavior, malware verdict or composite risk score are produced.</p>
  </>
}
