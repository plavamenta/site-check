import { useContext, useState } from 'react'
import { useNavigate } from 'react-router'
import { useInvestigation } from '../../hooks/useInvestigation'
import { DomainInfoContext } from '../../hooks/useDomainInfo'
import { useNetworkInventory } from '../../hooks/useNetworkInventory'
import { useTabAnalysis } from '../../hooks/useAnalysisStatus'
import { capturePivot, addPivot, caseExportRows, PIVOT_SECTIONS, workspaceRoute } from '../../utils/investigationCase'
import { ExportButtons } from './ExportButtons'
import IOCPivotActions from '../threat-hunting/IOCPivotActions'

function SavedRows({ label, headers, rows }) {
  const [page, setPage] = useState(1)
  const pages = Math.max(1, Math.ceil(rows.length / 15))
  const current = Math.min(pages, page)
  return <details><summary>{label} · {rows.length}</summary>
    {rows.length > 0 ? <div className="dns-table-wrapper"><table>
      <thead><tr>{headers.map(header => <th key={header}>{header}</th>)}</tr></thead>
      <tbody>{rows.slice((current - 1) * 15, current * 15).map((row, index) => <tr key={index}>
        {row.map((value, column) => <td key={column} className="ioc-value">{value ?? '—'}</td>)}
      </tr>)}</tbody></table></div> : <p className="data-source">No captured entries.</p>}
    {pages > 1 && <div className="pagination">
      <button type="button" aria-label={'Previous ' + label + ' page'} className="pagination-arrow pagination-prev"
        disabled={current === 1} onClick={() => setPage(current - 1)} />
      <span>{current}/{pages}</span>
      <button type="button" aria-label={'Next ' + label + ' page'} className="pagination-arrow pagination-next"
        disabled={current === pages} onClick={() => setPage(current + 1)} />
    </div>}
  </details>
}

export default function InvestigationBar({ domain, tab }) {
  const investigation = useInvestigation()
  const navigate = useNavigate()
  // Read currently available evidence; do not trigger a domain lookup here.
  const domainInfo = useContext(DomainInfoContext)
  const inventory = useNetworkInventory()
  const analysis = useTabAnalysis(tab)
  const active = investigation.active
  const relevant = active && (active.root === domain || active.pivots.some(p => p.hostname === domain))
  const isPivot = relevant && Object.hasOwn(PIVOT_SECTIONS, tab) && active.pivots.some(p => p.hostname === domain)
  if (!relevant && !investigation.saved.length) return null

  function openRoot(item) {
    investigation.update(item)
    navigate(workspaceRoute(item.root, 'threat-hunting'), { state: { initialTargetURL: item.target_url } })
    window.scrollTo(0, 0)
  }
  function saveEvidence() {
    const data = domainInfo?.data
    // Curated base-domain metadata only. Registration contacts are omitted.
    const base = data ? { checked_at: data.api?.checked_at, status: data.api?.status,
      registration: data.registration ? {
        registrar: data.registration.registrar, registration_date: data.registration.registration_date,
        expiration_date: data.registration.expiration_date
      } : null,
      endpoints: (data.endpoints || []).map(e => ({ ip: e.ip, ssl: e.ssl ? {
        valid: e.ssl.valid, expiration_date: e.ssl.expiration_date, fingerprint_sha256: e.ssl.fingerprint_sha256
      } : null }))
    } : null
    const evidence = {
      coverage: analysis.coverage.map(({ id, label, status, checkedAt, detail, findingsJSON }) =>
        ({ id, label, status, checkedAt, detail, findings: JSON.parse(findingsJSON || '[]') })),
      domain: base,
      network: tab === 'general' ? null : {
        scope: inventory.scope, restored_at: inventory.inventoryRestoredAt,
        verification: inventory.verification, discovery_sources: inventory.discoverySources,
        discovery_page: inventory.discovery?.domain === inventory.scope ? {
          subdomains: inventory.discovery.data?.subdomains,
          details: inventory.discovery.data?.details,
          total_found: inventory.discovery.data?.total_found,
          retained_count: inventory.discovery.data?.retained_count,
          page: inventory.discovery.data?.page,
          checked_at: inventory.discovery.data?.api?.checked_at,
          truncated: inventory.discovery.data?.truncated
        } : null,
        manual_hostnames: inventory.manualHostnames, cname_reports: inventory.cnameReports,
        bgp_reports: inventory.bgpReports, hosting_reports: inventory.hostingReports
      }
    }
    investigation.persist(capturePivot(active, domain, tab, evidence))
  }
  return <section className="panel workspace-overview investigation-bar">
    <h3>Investigation</h3>
    {!!investigation.saved.length && <label>Saved investigations
      <select value={relevant && investigation.saved.some(item => item.id === active.id) ? active.id : ''}
        onChange={e => { const item = investigation.saved.find(c => c.id === e.target.value); if (item) openRoot(item) }}>
        <option value="">Open a saved investigation…</option>
        {investigation.saved.map(item => <option key={item.id} value={item.id}>{item.root} · {item.updated_at.slice(0, 16).replace('T', ' ')}</option>)}
      </select>
    </label>}
    {relevant && <>
      <p className="data-source">Original target: {active.target_url} · {active.hunting.api?.checked_at || active.updated_at}</p>
      <div className="ioc-reputation-actions">
        {(domain !== active.root || tab !== 'threat-hunting') && <button type="button" onClick={() => openRoot(active)}>Return to investigation</button>}
        {isPivot && <button type="button" disabled={analysis.pending > 0 || !analysis.attempted} onClick={saveEvidence}>Capture and save current evidence</button>}
        <button type="button" onClick={() => investigation.persist()}>Save investigation</button>
        {investigation.saved.some(item => item.id === active.id) && <button type="button"
          onClick={() => { if (window.confirm('Delete this saved investigation from this browser?')) investigation.remove(active.id) }}>Delete saved investigation</button>}
      </div>
      <details>
        <summary>Captured evidence · {active.hunting.summary.unique_contents} unique scripts · {active.hunting.ioc?.distinct_indicators ?? 0} IOC candidates · {active.pivots.length} pivots</summary>
        <p className="data-source">Saved snapshot; not automatically rechecked. Collect scripts again to enable new IOC provider lookups.</p>
        <p>{active.hunting.threat_findings?.finding_records ?? 0} finding records · {active.hunting.reputation?.length ?? 0} provider results</p>
        {active.pivots.map(p => <div key={p.hostname} className="investigation-pivot">
          <strong>{p.indicator}</strong>
          <div className="ioc-reputation-actions">{Object.keys(PIVOT_SECTIONS).map(section =>
            <button key={section} type="button" onClick={() => navigate(workspaceRoute(p.hostname, section))}>
              {PIVOT_SECTIONS[section]}{p.sections[section] ? ' · saved' : ''}
            </button>)}</div>
        </div>)}
        <SavedRows key={active.id + '-findings'} label="Threat finding records" headers={['Script SHA-256', 'Rule', 'Priority / confidence', 'Evidence / explanation']}
          rows={(active.hunting.threat_findings?.scripts || []).flatMap(s => s.findings.map(f => [
            s.sha256, f.rule_id, f.review_priority + ' · ' + f.confidence,
            f.description + (f.rule_author ? ' · Author: ' + f.rule_author : '') + (f.rule_license ? ' · ' + f.rule_license : '') + (f.first_line != null ? ' · line ' + f.first_line : '') + (f.first_sampled_offset != null ? ' · byte ' + f.first_sampled_offset : '')
          ]))} />
        <SavedRows key={active.id + '-indicators'} label="Indicator candidates" headers={['Indicator', 'Type', 'Scripts', 'Investigation']}
          rows={(active.hunting.ioc?.indicators || []).map(i => [i.value, i.type, i.script_count,
            <IOCPivotActions candidate={active.hunting.candidates?.find(c => c.type === i.type && c.value === i.value)}
              onPivot={(candidate, section) => {
                const next = addPivot(active, candidate, section)
                investigation.update(next)
                navigate(workspaceRoute(next.pivots.at(-1).hostname, section))
              }} />])} />
        <SavedRows key={active.id + '-reputation'} label="IOC reputation results" headers={['Indicator', 'Provider', 'Status', 'Provider evidence', 'Lookup time']}
          rows={(active.hunting.reputation || []).map(r => [r.candidate.value, r.provider, r.report?.api?.status || 'error',
            r.report ? Object.entries(r.report.metrics || {}).map(([k, v]) => k + ': ' + v).join(' · ') : r.error, r.report?.api?.checked_at])} />
      </details>
      <ExportButtons name={active.root + '-investigation'} data={active} rows={caseExportRows(active)} />
      <p className="data-source">Local browser storage only. Save explicitly; exports can contain investigation indicators and reference paths.</p>
    </>}
    {investigation.notice && <p role="status" className="data-source">{investigation.notice}</p>}
  </section>
}
