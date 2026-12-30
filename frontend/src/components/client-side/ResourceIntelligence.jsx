import { useAnalysisError } from '../../hooks/useAnalysisError'
import { useEffect, useId, useRef, useState } from 'react'
import { apiRequest } from '../../api/client'
import { useWebSectionCheck } from '../../hooks/useAnalysisStatus'
import { useCheckAllStep } from '../../hooks/useCheckAll'
import { useReportHydration } from '../../hooks/useReportTransfer'
import { useLocalResearch } from '../../hooks/useLocalResearch'
import { targetRequest } from '../../utils/reportTransfer'
import { validateClientTarget } from '../../hooks/useClientSideAnalysis'
import { cleanScriptSnapshots, scriptSnapshot, previousScriptSnapshot, compareScripts } from '../../utils/scriptMonitoring'
import { formatDateTime } from '../../utils/formatters'
import { PanelCheckStatus } from '../shared/AnalysisStatus'
import AnalysisState from '../shared/AnalysisState'
import APIOutcomeNotice from '../shared/APIOutcomeNotice'
import DocLink from '../shared/DocLink'
import ErrorNotice from '../shared/ErrorNotice'
import CSPResourceCorrelation from '../server-side/CSPResourceCorrelation'

const stamp = value => formatDateTime(value, { compact: true, utc: true, fallback: '—' })
const integrityLabels = {
  match: 'Byte hash matches', mismatch: 'Hash mismatch', not_declared: 'Not declared',
  not_checked: 'Not verified', invalid_or_unsupported: 'Invalid / unsupported', unavailable: 'Not assessed'
}
const activityLabels = {
  collected: 'Collected', skipped: 'Not collected', blocked: 'Blocked',
  unavailable: 'Unavailable', truncated: 'Truncated', missing: 'Missing response', observed: 'Responded'
}

function Status({ value, tone }) {
  return <span className={'client-status client-' + (tone || 'neutral')}>{value}</span>
}
function ResourceTable({ rows, columns, label, empty }) {
  const [limit, setLimit] = useState(15)
  if (!rows.length) return <AnalysisState>{empty}</AnalysisState>
  return <>
    <div className="dns-table-wrapper">
      <table className="client-table client-resource-table" aria-label={label}>
        <thead><tr>{columns.map(([key]) => <th key={key}>{key}</th>)}</tr></thead>
        <tbody>{rows.slice(0, limit).map((row, index) => <tr key={index}>
          {columns.map(([key, render]) => <td key={key}>{render(row)}</td>)}
        </tr>)}</tbody>
      </table>
    </div>
    {rows.length > limit && <div className="client-resource-actions"><button type="button" onClick={() => setLimit(n => n + 15)}>Show more ({rows.length - limit})</button></div>}
  </>
}

function HashValue({ value }) {
  return value ? <code className="client-resource-hash">{value}</code> : '—'
}

function IntegrityTable({ report }) {
  return <>
    <h4>Subresource integrity verification</h4>
    <ResourceTable label="Verified script integrity" rows={report.scripts || []} empty="No external script references were collected."
      columns={[
        ['Script reference', r => <><span className="client-url">{r.url || 'Unsupported reference'}</span><small className="data-source">{r.scope} · {r.script_type}</small></>],
        ['Collection', r => <><Status value={activityLabels[r.status] || r.status} tone={r.status === 'collected' ? 'info' : 'review'}/><small className="data-source">{r.reason || (r.size_bytes == null ? '' : r.size_bytes.toLocaleString() + ' bytes')}</small></>],
        ['Integrity', r => <><Status value={integrityLabels[r.integrity?.status] || 'Not assessed'} tone={r.integrity?.status === 'mismatch' ? 'warning' : r.integrity?.status === 'match' ? 'info' : 'neutral'}/>
          {r.integrity?.algorithm && <small className="data-source">{r.integrity.algorithm.toUpperCase()}</small>}
          {r.integrity?.expected?.length > 0 && <details className="client-resource-details"><summary>Compare digests</summary>
            <small>Declared ({r.integrity.algorithm})</small>{r.integrity.expected.map(value => <HashValue key={value} value={value}/>)}
            <small>Retrieved ({r.integrity.algorithm})</small><HashValue value={r.integrity.actual}/>
          </details>}</>],
        ['SHA-256', r => <HashValue value={r.sha256}/>]
      ]}/>
    <p className="data-source">Only complete response bytes can match or mismatch. The strongest supported declared algorithm is compared; alternative hashes of that strength are accepted. A mismatch can indicate changed bytes or stale metadata and is not proof of malicious code. A byte match does not establish browser acceptance, cross-origin CORS eligibility or code safety.</p>
  </>
}

function Monitoring({ current, observations, saved, savedCount, save, clear, storageError }) {
  const [filter, setFilter] = useState('')
  const previous = previousScriptSnapshot(current, observations)
  const changes = compareScripts(previous, current)
  const matching = changes?.filter(row => !filter || row.status === filter) || []
  return <>
    <div className="client-resource-heading"><h4>Script Change Detection</h4>
      <button type="button" disabled={!current || saved} onClick={save}>{saved ? 'Observation saved' : 'Save current observation'}</button>
    </div>
    {storageError && <ErrorNotice message="Browser storage unavailable. Saved observations remain in this view only."/>}
    {current && <p className="data-source">Current: {stamp(current.at)} · {current.thirdParty ? 'Cross-origin enabled' : 'Same-origin collection'}{current.complete ? '' : ' · incomplete reference inventory'}</p>}
    {!changes ? <AnalysisState>No earlier comparable observation. Refresh this analysis to compare or save the current observation to compare after a reload.</AnalysisState> : <>
      <p className="data-source">Baseline: {stamp(previous.at)} → {stamp(current.at)} UTC</p>
      <div className="client-resource-metrics">{['Modified', 'Unchanged', 'New', 'Removed', 'Unverified'].map(status =>
        <button type="button" key={status} aria-pressed={filter === status} onClick={() => setFilter(filter === status ? '' : status)}>
          <span>{status}</span><strong>{changes.filter(row => row.status === status).length}</strong>
        </button>)}</div>
      <div className="client-resource-actions"><label>Change type <select value={filter} onChange={event => setFilter(event.target.value)}>
        <option value="">All changes</option>{[...new Set(changes.map(row => row.status))].map(status => <option key={status}>{status}</option>)}
      </select></label></div>
      <ResourceTable label="Script change comparison" rows={matching} empty="No entries match the selected filter." columns={[
        ['Reference', r => <span className="client-url">{r.url}</span>],
        ['Change', r => <Status value={r.status} tone={r.status === 'Modified' ? 'warning' : r.status === 'New' || r.status === 'Removed' ? 'review' : 'neutral'}/>],
        ['Previous SHA-256', r => <HashValue value={r.previousHash}/>],
        ['Current SHA-256', r => <HashValue value={r.sha256}/>]
      ]}/>
    </>}
    <p className="data-source">Compares exact approved reference identities for the same requested and final page and collection scope. A changed hash is not an attack indicator by itself; a removed reference requires a complete current inventory. Session observations are retained in memory; only explicit saves persist redacted URLs and hashes locally (up to 10).</p>
    <button type="button" disabled={!savedCount} onClick={clear} className="client-secondary-button">Clear saved observations ({savedCount})</button>
  </>
}

function DependencyAdvisories({ report }) {
  const advisory = report.advisories || {}
  const results = advisory.results || []
  return <>
    <h4>JavaScript dependency vulnerability lookup</h4>
    <p className="data-source">OSV · {advisory.status?.replaceAll('_', ' ') || 'not checked'}{advisory.checked_at ? ' · ' + stamp(advisory.checked_at) : ''}{advisory.reason ? ' · ' + advisory.reason : ''}{advisory.omitted ? ' · ' + advisory.omitted + ' hints omitted' : ''}</p>
    <ResourceTable label="Dependency advisory results" rows={report.dependencies || []} empty="No recognized library version hints in the sampled references." columns={[
      ['Library', r => r.name],
      ['npm package / version hint', r => <>{r.package} · {r.version || 'Version unknown'}<small className="data-source">{r.basis}</small></>],
      ['Advisory result', r => {
        const result = results.find(item => item.package === r.package && item.version === r.version)
        if (!r.eligible) return 'Exact supported version unavailable'
        if (!result) return advisory.status === 'not_checked' ? 'Not checked' : 'Not assessed'
        return <><Status value={result.status === 'matches' ? 'Advisories returned' : result.status === 'no_matches' ? 'No advisory matches' : 'Incomplete'} tone={result.advisory_ids?.length ? 'review' : 'neutral'}/>
          <div className="client-advisory-links">{(result.advisory_ids || []).filter(id => /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(id)).map(id =>
            <a key={id} href={'https://osv.dev/vulnerability/' + encodeURIComponent(id)} target="_blank" rel="noreferrer">{id}</a>)}</div></>
      }]
    ]}/>
    <p className="data-source">Only recognized npm package names and exact version hints are sent to OSV when enabled. URL hints do not authenticate a package or installed version. No advisory matches is not proof of safety; no runtime dependency or exploitability assessment is performed.</p>
  </>
}

function ExternalAvailability({ report }) {
  const scripts = (report.scripts || []).filter(row => row.scope === 'cross_origin').map(row => ({ ...row, kind: 'script' }))
  return <>
    <h4>Potential stale external resources</h4>
    <ResourceTable label="External resource availability" rows={[...scripts, ...(report.external_resources || [])]} empty="No sampled cross-origin script, image or stylesheet references." columns={[
      ['Reference', r => <><span className="client-url">{r.url}</span><small className="data-source">{r.kind}</small></>],
      ['HTTP', r => r.http_status ?? '—'],
      ['Observation', r => <><Status value={[404, 410].includes(r.http_status) ? 'Potential stale reference' : activityLabels[r.status] || r.status} tone={[404, 410].includes(r.http_status) ? 'warning' : 'neutral'}/><small className="data-source">{r.reason}</small></>]
    ]}/>
    <p className="data-source">HTTP 404/410 is a candidate for review, not proof of an abandoned domain, takeover or malicious behavior. DNS, TLS, robots and other failures are inconclusive. Cross-origin script collection and stylesheet/image samples require explicit opt-in.</p>
  </>
}

function ServiceWorkers({ report }) {
  return <>
    <h4>Service worker reference inventory</h4>
    <p className="data-source">Static coverage: {report.service_worker_status || 'unavailable'} · {report.summary?.worker_sources_scanned ?? '—'} script sources inspected</p>
    <ResourceTable label="Service worker references" rows={report.service_workers || []} empty="No registration references found in the inspected script sources." columns={[
      ['Script source', r => <span className="client-url">{r.script}</span>],
      ['Registration reference', r => r.url ? <span className="client-url">{r.url}</span> : 'Dynamic or unsupported expression'],
      ['Line', r => r.line]
    ]}/>
    <p className="data-source">Syntactic navigator.serviceWorker.register references in collected executable JavaScript. Worker scripts are not requested through these references, registered, executed or tested. Indirect calls and dynamic URLs may be missed.</p>
  </>
}

export default function ResourceIntelligence({ domain, targetURL, clientReport }) {
  const [expanded, setExpanded] = useState(false)
  const id = useId()
  const [thirdParty, setThirdParty] = useState(false)
  const [lookup, setLookup] = useState(false)
  const [report, setReport] = useState(null)
  const [session, setSession] = useState([])
  const [pending, setPending] = useState(false)
  const [error, setError, failure] = useAnalysisError('')
  const request = useRef(null)
  const history = useLocalResearch('script-monitoring', domain, { snapshots: [] }, cleanScriptSnapshots)

  function accept(data) {
    setReport(data)
    const observation = scriptSnapshot(data)
    if (observation) setSession(old => cleanScriptSnapshots({ snapshots: [...old, observation] }).snapshots)
  }
  useReportHydration([targetRequest('/api/client-side/resources/', domain, targetURL)], ([data]) => {
    if (data && Array.isArray(data.scripts) && data.target_url === targetURL && data.hostname === domain) {
      setThirdParty(false); setLookup(false); accept(data); setError('')
    }
  }, pending)
  useEffect(() => () => request.current?.abort(), [])
  useWebSectionCheck('client-side', 'resource-intelligence', report, { loading: pending, error, failure })
  useCheckAllStep('resource-intelligence', () => collect(false), { retry: () => collect(true), busy: pending })

  async function collect(refresh) {
    if (request.current) return
    let selected
    try { selected = validateClientTarget(targetURL, domain) } catch (err) { setError(err); return }
    const controller = new AbortController()
    request.current = controller
    setPending(true); setError('')
    try {
      const params = new URLSearchParams({ path: selected.path, scheme: selected.scheme })
      if (thirdParty) params.set('include_third_party', 'true')
      if (lookup) params.set('lookup_advisories', 'true')
      if (refresh) params.set('refresh', 'true')
      const data = await apiRequest('/api/client-side/resources/' + encodeURIComponent(domain) + '?' + params,
        { signal: controller.signal, cache: 'no-store', keepReport: true, errorMessage: 'Resource analysis failed' })
      if (!controller.signal.aborted) {
        if (!Array.isArray(data.scripts) || data.target_url !== selected.url || data.hostname !== domain)
          throw new Error('Unexpected resource analysis result.')
        accept(data)
      }
    } catch (err) {
      if (!controller.signal.aborted) { setError(err); setReport(null) }
    } finally {
      if (request.current === controller) request.current = null
      if (!controller.signal.aborted) setPending(false)
    }
  }
  function cancel() {
    const controller = request.current
    request.current = null
    controller?.abort()
    setPending(false)
  }
  const current = scriptSnapshot(report)
  const observations = cleanScriptSnapshots({ snapshots: [...history.data.snapshots, ...session] }).snapshots
  const saved = current && history.data.snapshots.some(r => r.target === current.target && r.pageId === current.pageId && r.thirdParty === current.thirdParty && r.at === current.at)
  const usable = report?.summary && ['ok', 'partial', 'no_data'].includes(report.api?.status || report.status)
  return (
    <section id="client-resource-intelligence" className="panel client-panel" style={{ '--client-accent': '#84B8ED' }}>
      <button type="button" className="client-panel-toggle" aria-expanded={expanded} aria-controls={id} onClick={() => setExpanded(x => !x)}>
        <span>Resource Integrity &amp; Monitoring<PanelCheckStatus anchor="client-resource-intelligence"/></span>
        <span aria-hidden="true">{expanded ? '−' : '+'}</span>
      </button>
      <DocLink anchor="client-resource-intelligence" label="Resource Integrity & Monitoring"/>
      <div id={id} className="client-panel-content client-resource-content" hidden={!expanded}>
        <p className="panel-description">Collect executable script bytes under the existing public-destination and response-size policy, verify SRI and compare collected references over time. The normal HTML analysis does not download script bodies.</p>
        <div className="client-resource-options">
          <label><input type="checkbox" disabled={pending} checked={thirdParty} onChange={event => setThirdParty(event.target.checked)}/> Include cross-origin scripts and bounded stylesheet/image probes</label>
          <label><input type="checkbox" disabled={pending} checked={lookup} onChange={event => setLookup(event.target.checked)}/> Query OSV for recognized public npm package/version hints</label>
        </div>
        <div className="client-resource-actions">
          <button type="button" disabled={pending} onClick={() => collect(Boolean(report))}>{pending ? 'Collecting…' : report ? 'Refresh & compare' : 'Analyze resources'}</button>
          {pending && <button type="button" onClick={cancel}>Cancel</button>}
          {report && <span className="data-source">{stamp(report.api?.checked_at || report.checked_at)}{report.api?.cached ? ' · Cached observation' : ''}</span>}
        </div>
        {error && <ErrorNotice message={error}/>}
        <APIOutcomeNotice report={report}/>
        {pending && <AnalysisState kind="loading">Collecting bounded resource samples…</AnalysisState>}
        {usable && <>
          <p className="data-source">Sampled page: {report.page_url} · {report.include_third_party ? 'Cross-origin enabled' : 'Same-origin only'}</p>
          <div className="client-resource-metrics">
            {[['Collected scripts', report.summary.collected], ['SRI matches', report.summary.sri_matches],
              ['SRI mismatches', report.summary.sri_mismatches], ['Unverified SRI', report.summary.sri_unverified],
              ['Potential stale external', report.summary.missing_external]].map(([label, count]) =>
              <div key={label}><span>{label}</span><strong>{count ?? '—'}</strong></div>)}
          </div>
          <IntegrityTable report={report}/>
          <Monitoring current={current} observations={observations} saved={saved} savedCount={history.data.snapshots.length}
            save={() => current && history.save(old => ({ snapshots: [...old.snapshots, current] }))}
            clear={history.clear} storageError={history.storageError}/>
          <DependencyAdvisories report={report}/>
          <ExternalAvailability report={report}/>
          <ServiceWorkers report={report}/>
        </>}
        <CSPResourceCorrelation domain={domain} targetURL={targetURL} clientReport={clientReport}/>
      </div>
    </section>
  )
}
