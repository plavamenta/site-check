import { useEffect, useRef, useState } from 'react'
import IOCPivotActions from './IOCPivotActions'
import AnalysisState from '../shared/AnalysisState'
import { ExportButtons } from '../shared/ExportButtons'
import { apiRequest } from '../../api/client'
import { useAnalysisCheck } from '../../hooks/useAnalysisStatus'
import { STATUS_LABELS, reportStatus } from '../../utils/analysisStatus'
import { IOC_TYPES } from '../../utils/iocResults'
import { METRIC_LABELS, PROVIDER_NOTES, resultKey, resultMatches, reputationCoverage, reputationExportRows } from '../../utils/iocReputation'

const PAGE_SIZE = 15
function candidateLabel(candidate) {
  return candidate.origin === 'collected_script' ? 'Collected script SHA-256'
    : candidate.origin === 'both' ? 'SHA-256 · collected and extracted' : IOC_TYPES[candidate.type]
}
function time(value) {
  return value && Number.isFinite(Date.parse(value)) ? new Date(value).toISOString().replace('T', ' ').slice(0, 19) + ' UTC' : '—'
}

export default function IOCReputation({ report, loading, selectedId, onSelect, onResultsChange, onPivot }) {
  const snapshot = report?.ioc_reputation
  const candidates = snapshot?.candidates || []
  const [providerChoice, setProvider] = useState('')
  const [consentKey, setConsentKey] = useState(null)
  const [results, setResults] = useState({})
  const [pending, setPending] = useState(null)
  const [expired, setExpired] = useState(false)
  const [page, setPage] = useState(1)
  const [search, setSearch] = useState('')
  const active = useRef(null)
  useEffect(() => () => active.current?.abort(), [])
  useEffect(() => { onResultsChange?.(snapshot?.snapshot_id, results) }, [snapshot?.snapshot_id, results, onResultsChange])
  const coverage = reputationCoverage(results, Boolean(pending))
  const count = Object.keys(results).length
  useAnalysisCheck('threat-hunting', 'ioc-reputation', null, {
    status: coverage.status,
    checkedAt: coverage.lastChecked,
    detail: count ? count + ' manual provider lookups · ' + coverage.incomplete + ' incomplete' : 'Manual lookup only'
  })

  if (loading) return <AnalysisState>Collect scripts before checking indicators.</AnalysisState>
  if (!snapshot) return <AnalysisState>Run script collection to obtain indicator candidates and complete script hashes.</AnalysisState>
  if (!candidates.length) return <AnalysisState>No extracted indicators or complete script hashes are available.</AnalysisState>

  const candidate = candidates.find(item => item.indicator_id === selectedId)
  const normalize = value => value.toLowerCase().replaceAll('[.]', '.').replaceAll('[:]', ':').replaceAll('hxxp', 'http')
  const filtered = candidates.filter(item => item.indicator_id === selectedId || normalize(item.value).includes(normalize(search.trim())))
  const provider = candidate?.providers.includes(providerChoice) ? providerChoice : (candidate?.providers[0] || '')
  const eligible = candidates.filter(item => item.providers.length).length
  const entries = Object.values(results).reverse()
  const totalPages = Math.max(1, Math.ceil(entries.length / PAGE_SIZE))
  const currentPage = Math.min(page, totalPages)
  const selectionKey = candidate && provider ? resultKey(candidate.indicator_id, provider) : null
  const consent = selectionKey !== null && consentKey === selectionKey
  const current = candidate && provider ? results[resultKey(candidate.indicator_id, provider)] : null

  async function check(refresh = false) {
    if (!candidate || !provider || !consent || active.current || expired || !snapshot.snapshot_id) return
    const key = resultKey(candidate.indicator_id, provider)
    const controller = new AbortController()
    active.current = controller
    setPending(key)
    setConsentKey(null)
    try {
      const data = await apiRequest('/api/threat-hunting/ioc-reputation/' + encodeURIComponent(report.hostname), {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ snapshot_id: snapshot.snapshot_id, indicator_id: candidate.indicator_id,
          provider, consent: true, refresh }),
        signal: controller.signal, cache: 'no-store', keepReport: true, errorMessage: 'IOC lookup failed'
      })
      if (!resultMatches(data, snapshot.snapshot_id, candidate, provider)) throw new Error('Unexpected IOC reputation response.')
      if (!controller.signal.aborted) {
        setResults(previous => ({ ...previous, [key]: { candidate, provider, report: data } }))
        setPage(1)
      }
    } catch (error) {
      if (!controller.signal.aborted) {
        if (error.status === 409) setExpired(true)
        setResults(previous => ({ ...previous, [key]: { candidate, provider, error: error.message || 'IOC lookup failed' } }))
        setPage(1)
      }
    } finally {
      if (active.current === controller) active.current = null
      if (!controller.signal.aborted) setPending(null)
    }
  }

  return <>
    <div className="info-grid">
      <div className="info-card"><span>Eligible candidates</span><strong>{eligible} / {candidates.length}</strong></div>
      <div className="info-card"><span>Provider lookups</span><strong>{count}</strong></div>
      <div className="info-card"><span>Completed lookups</span><strong>{coverage.observed}</strong></div>
      <div className="info-card"><span>Incomplete lookups</span><strong>{coverage.incomplete}</strong></div>
    </div>
    <p className="data-source">Manual only · no bulk queries, script uploads or direct contact with indicators by Site/Check. A lookup shares the selected indicator with the external provider.</p>
    <div className="ioc-reputation-controls">
      <label>Search indicators
        <input value={search} placeholder="Domain, URL, IP or hash…" onChange={event => setSearch(event.target.value)} />
      </label>
      <label>Indicator
        <select aria-label="Select extracted indicator" value={candidate?.indicator_id || ''} disabled={Boolean(pending)}
          onChange={event => { onSelect(event.target.value); setConsentKey(null); setProvider('') }}>
          <option value="">Select an indicator…</option>
          {filtered.map(item => <option key={item.indicator_id} value={item.indicator_id}>
            {candidateLabel(item)} · {item.value}{item.providers.length ? '' : ' (not eligible)'}
          </option>)}
        </select>
      </label>
      <IOCPivotActions candidate={candidate} onPivot={onPivot} disabled={Boolean(pending)} />
      {candidate && !candidate.providers.length && <AnalysisState>{candidate.reason}</AnalysisState>}
      {candidate?.providers.length > 0 && <>
        <label>Provider
          <select value={provider} aria-label="Select reputation provider" disabled={Boolean(pending)}
            onChange={event => { setProvider(event.target.value); setConsentKey(null) }}>
            {candidate.providers.map(name => <option key={name}>{name}</option>)}
          </select>
        </label>
        <p className="data-source">{PROVIDER_NOTES[provider]}</p>
        {candidate.hash_bases?.includes('inline_utf8') && <p className="data-source">Inline script hash is based on parsed UTF-8 text, not an independently downloaded file.</p>}
        <label className="script-third-party-option" key={candidate.indicator_id + ':' + provider}>
          <input type="checkbox" checked={consent} disabled={Boolean(pending) || expired}
            onChange={event => setConsentKey(event.target.checked ? selectionKey : null)} />
          I confirm this indicator is not confidential or sensitive and may be shared with {provider}.
        </label>
        <div className="ioc-reputation-actions">
          <button type="button" disabled={!consent || Boolean(pending) || expired} onClick={() => check(false)}>Check reputation</button>
          {current && <button type="button" disabled={!consent || Boolean(pending) || expired} onClick={() => check(true)}>Refresh provider report</button>}
        </div>
      </>}
    </div>
    {pending && <AnalysisState kind="loading" progress>Checking selected indicator with provider…</AnalysisState>}
    {expired && <AnalysisState>IOC snapshot expired or changed. Run script collection again to enable further lookups.</AnalysisState>}
    {entries.length > 0 && <>
      <div className="dns-table-wrapper"><table className="ioc-reputation-table">
        <thead><tr><th>Indicator</th><th>Provider</th><th>Outcome</th><th>Provider evidence</th><th>Event time</th><th>Lookup time</th></tr></thead>
        <tbody>{entries.slice((currentPage - 1) * PAGE_SIZE, currentPage * PAGE_SIZE).map(entry => {
          const data = entry.report
          return <tr key={resultKey(entry.candidate.indicator_id, entry.provider)}>
            <td className="ioc-value">{entry.candidate.value}<div className="data-source">{candidateLabel(entry.candidate)}</div></td>
            <td>{entry.provider}</td>
            <td>{STATUS_LABELS[reportStatus(data, { error: entry.error })]}
              {entry.error && <div className="data-source">{entry.error}</div>}
              {data?.api?.error && <div className="data-source">{data.api.error.message}</div>}
              {data?.api?.warnings?.map(warning => <div key={warning} className="data-source">{warning}</div>)}</td>
            <td>{data && Object.keys(data.metrics).length ? Object.entries(data.metrics).map(([key, value]) =>
              <div key={key}>{METRIC_LABELS[key] || key}: <strong>{value}</strong></div>) : '—'}</td>
            <td>{data?.event_label || '—'}{data?.event_at && <div>{time(data.event_at)}</div>}</td>
            <td>{time(data?.api?.checked_at)}{data && <div className="data-source">{data.api.cached === true ? 'Cached' : data.api.cached === false ? 'Live lookup' : 'Cache unknown'}</div>}</td>
          </tr>
        })}</tbody>
      </table></div>
      {totalPages > 1 && <div className="pagination">
        <button type="button" className="pagination-arrow pagination-prev" aria-label="Previous reputation results page"
          disabled={currentPage === 1} onClick={() => setPage(currentPage - 1)} />
        <span className="pagination-counter">{currentPage}/{totalPages}</span>
        <button type="button" className="pagination-arrow pagination-next" aria-label="Next reputation results page"
          disabled={currentPage === totalPages} onClick={() => setPage(currentPage + 1)} />
      </div>}
      <ExportButtons name={report.hostname + '-ioc-reputation'}
        data={{ target: report.target_url, results: entries }}
        rows={reputationExportRows(results)} />
    </>}
    <p className="data-source">Provider findings are independent observations, not a combined score or a malware verdict. No data does not establish safety. Extracted hash-like values are candidates; collected script SHA-256 values identify the inspected content. Domain eligibility is based on syntax, not DNS resolution.</p>
  </>
}
