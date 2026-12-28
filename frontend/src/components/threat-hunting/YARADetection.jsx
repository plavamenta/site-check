import { useState } from 'react'
import AnalysisState from '../shared/AnalysisState'
import { ExportButtons } from '../shared/ExportButtons'
import { uniqueYARAScripts, yaraExportRows } from '../../utils/yaraResults'

const PAGE_SIZE = 15
const PRIORITIES = ['informational', 'low', 'medium', 'high', 'unspecified']
const CLASSIFICATIONS = ['heuristic', 'signature', 'unspecified']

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

function RuleProvenance({ rule }) {
  return <div className="data-source">
    {[rule.category, rule.author && 'Author: ' + rule.author, rule.version && 'Version: ' + rule.version, rule.license].filter(Boolean).join(' · ')}
    {rule.reference && <div className="ioc-value">{rule.reference}</div>}
    {rule.license_url && <div className="ioc-value">{rule.license_url}</div>}
  </div>
}

function ScriptIdentity({ script }) {
  return <>{script.url || 'Inline script #' + script.index}
    <div className="data-source" title={script.sha256}>SHA-256: {script.sha256.slice(0, 12)}…</div>
    {script.references.length > 1 && <div className="data-source">{script.references.length} inventory entries share this content</div>}
  </>
}

export default function YARADetection({ report, loading }) {
  const [search, setSearch] = useState('')
  const [priority, setPriority] = useState('')
  const [classification, setClassification] = useState('')
  const [matchPage, setMatchPage] = useState(1)
  const [scriptPage, setScriptPage] = useState(1)
  const [showCatalog, setShowCatalog] = useState(false)
  if (loading) return <AnalysisState kind="loading" progress>Scanning collected scripts with local YARA rules…</AnalysisState>
  const summary = report?.yara
  if (!summary) return <AnalysisState>{report ? 'No YARA scan was available.' : 'Run script collection to scan JavaScript with local YARA rules.'}</AnalysisState>
  const scripts = uniqueYARAScripts(report.scripts)
  const ruleset = summary.ruleset
  const needle = search.trim().toLowerCase()
  const matchingScripts = scripts.filter(script => [
    script.sha256, ...script.references.flatMap(ref => [ref.url, ref.index, ref.kind]),
    ...script.yara.matches.flatMap(match => [match.rule, match.title, match.namespace, match.category, match.author])
  ].some(value => String(value ?? '').toLowerCase().includes(needle)))
  const matches = matchingScripts.flatMap(script => script.yara.matches
    .filter(match => (!priority || priority === match.priority) && (!classification || classification === match.classification))
    .filter(match => !needle || [script.sha256, ...script.references.flatMap(ref => [ref.url, ref.index, ref.kind]),
      match.rule, match.title, match.namespace, match.category, match.author].some(value => String(value ?? '').toLowerCase().includes(needle)))
    .map(match => ({ script, ...match })))
  const scriptTotal = Math.max(1, Math.ceil(matchingScripts.length / PAGE_SIZE))
  const matchTotal = Math.max(1, Math.ceil(matches.length / PAGE_SIZE))
  const currentScript = Math.min(scriptPage, scriptTotal)
  const currentMatch = Math.min(matchPage, matchTotal)
  return <>
    <div className="info-grid">
      <div className="info-card"><span>Rules loaded</span><strong>{ruleset?.rules_loaded ?? '—'}</strong></div>
      <div className="info-card"><span>Unique scripts scanned</span><strong>{summary.scanned_scripts}</strong></div>
      <div className="info-card"><span>Scripts with matches</span><strong>{summary.scripts_with_matches}</strong></div>
      <div className="info-card"><span>Distinct matched rules</span><strong>{summary.distinct_rules_matched}</strong></div>
    </div>
    {ruleset && <p className="data-source">{ruleset.engine} {ruleset.engine_version} · Ruleset SHA-256: <span title={ruleset.ruleset_sha256}>{ruleset.ruleset_sha256.slice(0, 16)}…</span></p>}
    {['partial', 'unavailable'].includes(summary.status) && <AnalysisState>Incomplete scan coverage. Some collected scripts could not be scanned or some referenced content was not collected. Review per-script status.</AnalysisState>}
    {summary.evidence_limited && <p className="data-source">Offset evidence is sampled (up to four positions per matched pattern and 128 per script); rule conditions were evaluated on the complete collected bytes.</p>}
    {ruleset && <div className="yara-catalog">
      <button type="button" aria-expanded={showCatalog} onClick={() => setShowCatalog(!showCatalog)}>
        {showCatalog ? 'Hide loaded rules' : 'View loaded rules'}
      </button>
      {showCatalog && <div className="dns-table-wrapper"><table className="yara-rule-table">
        <thead><tr><th>Rule</th><th>Classification</th><th>Review priority / confidence</th><th>Description</th></tr></thead>
        <tbody>{ruleset.rules.map(rule => <tr key={rule.namespace + ':' + rule.rule}>
          <td>{rule.rule}<div className="data-source">{rule.namespace}</div><RuleProvenance rule={rule} /></td><td>{rule.classification}</td>
          <td>{rule.priority} / {rule.confidence}</td><td>{rule.description || '—'}</td>
        </tr>)}</tbody>
      </table></div>}
    </div>}

    <div className="subdomain-controls discovery-filters" style={{ flexWrap: 'wrap' }}>
      <input aria-label="Search YARA matches" placeholder="Search script, hash or rule…" value={search}
        onChange={event => { setSearch(event.target.value); setMatchPage(1); setScriptPage(1) }} />
      <select aria-label="YARA review priority" value={priority} onChange={event => { setPriority(event.target.value); setMatchPage(1) }}>
        <option value="">All review priorities</option>
        {PRIORITIES.map(value => <option key={value} value={value}>{value}</option>)}
      </select>
      <select aria-label="YARA classification" value={classification} onChange={event => { setClassification(event.target.value); setMatchPage(1) }}>
        <option value="">All rule classifications</option>
        {CLASSIFICATIONS.map(value => <option key={value} value={value}>{value}</option>)}
      </select>
      <span className="data-source">{matches.length} matching rule / script pairs</span>
    </div>
    <h3>Rule matches</h3>
    {matches.length ? <div className="dns-table-wrapper"><table className="yara-match-table">
      <thead><tr><th>Rule</th><th>Classification</th><th>Review priority / confidence</th><th>Script</th><th>Pattern evidence (byte offsets)</th></tr></thead>
      <tbody>{matches.slice((currentMatch - 1) * PAGE_SIZE, currentMatch * PAGE_SIZE).map(match =>
        <tr key={match.script.sha256 + ':' + match.namespace + ':' + match.rule}>
          <td>{match.title}<div className="data-source">{match.namespace}:{match.rule}</div>
            <div className="data-source">{match.description}</div><RuleProvenance rule={match} /></td>
          <td>{match.classification}</td><td>{match.priority} / {match.confidence}</td>
          <td><ScriptIdentity script={match.script} /></td>
          <td>{match.evidence.length ? match.evidence.map(pattern => <div key={pattern.pattern} className="yara-pattern-evidence">
            {pattern.pattern} · {pattern.occurrences} occurrence(s)
            <div className="data-source">{pattern.samples.map(sample => sample.offset + ' (+' + sample.length + ' bytes)').join(', ') || 'Offset sample limit reached'}</div>
          </div>) : 'Rule condition matched without string evidence'}</td>
        </tr>)}</tbody>
    </table></div> : <AnalysisState>{summary.rule_matches ? 'No matching results for these filters.' : summary.scanned_scripts
      ? 'No rules matched the scanned content. This does not establish that scripts are safe.' : 'No script scan results were available.'}</AnalysisState>}
    <Pagination current={currentMatch} total={matchTotal} onChange={setMatchPage} label="YARA matches" />

    <h3>Scan coverage by script</h3>
    {matchingScripts.length ? <div className="dns-table-wrapper"><table className="yara-coverage-table">
      <thead><tr><th>Script</th><th>Scan status</th><th>Matching rules</th></tr></thead>
      <tbody>{matchingScripts.slice((currentScript - 1) * PAGE_SIZE, currentScript * PAGE_SIZE).map(script => <tr key={script.sha256}>
        <td><ScriptIdentity script={script} /></td><td>{script.yara.status === 'ok' ? 'Scanned' : 'Unavailable'}
          {script.yara.reason && <div className="data-source">{script.yara.reason}</div>}</td>
        <td>{script.yara.status === 'ok' ? script.yara.matches.length : '—'}</td>
      </tr>)}</tbody>
    </table></div> : <AnalysisState>{scripts.length ? 'No matching scripts.' : 'No complete script bytes were available for scanning.'}</AnalysisState>}
    <Pagination current={currentScript} total={scriptTotal} onChange={setScriptPage} label="YARA coverage" />
    <ExportButtons name={report.hostname + '-yara-detection'}
      data={{ target: report.target_url, checked_at: report.api?.checked_at, summary, scripts }}
      rows={yaraExportRows(scripts, ruleset)} disabled={!scripts.length} />
    <p className="data-source">Local YARA conditions match collected byte patterns, not runtime behavior. Heuristic matches require contextual review; signatures are artifact-specific and may miss variants. Neither establishes a malware verdict. No representative labeled corpus has been evaluated. Priority and confidence are rule metadata, not measured probabilities. No matched text or script bodies are exported.</p>
  </>
}
