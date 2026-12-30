import { useCheckAll, useCheckAllStep } from '../../hooks/useCheckAll'
import { useAnalysisCheck } from '../../hooks/useAnalysisStatus'
import AnalysisState from '../shared/AnalysisState'
import { summarizeStoredReports } from '../../utils/analysisStatus'
import { useEffect, useMemo, useRef, useState } from 'react'
import { apiRequest } from '../../api/client'
import { useNetworkInventory } from '../../hooks/useNetworkInventory'
import { Link, useLocation } from 'react-router'
import { enrichInfrastructureGroups } from '../../utils/hostInventory'
import DomainPanel from '../domain/DomainPanel'
import { ExportButtons } from '../shared/ExportButtons'
import DeliveryIndicators from '../shared/DeliveryIndicators'
import {
  enrichDeliveryGroups, matchesDeliveryFilter, deliverySearchText
} from '../../utils/deliveryIndicators'
import {
  GROUP_MODES,
  groupInfrastructureRows,
  filterInfrastructureGroups,
  normalizeIP,
  selectEnrichmentBatch
} from '../../utils/infrastructureMapping'

const PAGE_SIZE = 15

function Values({ values, empty = '—' }) {
  if (!values.length) return empty

  return (
    <div style={{ overflowWrap: 'anywhere' }}>
      {values.slice(0, 3).join(', ')}
      {values.length > 3 && (
        <details>
          <summary>{values.length - 3} more</summary>
          {values.slice(3).map(value => <div key={value}>{value}</div>)}
        </details>
      )}
    </div>
  )
}

function InfrastructureMapping({ rows = [], inventory = [], loading = false, exportData }) {
  const { state } = useLocation()
  const batch = useCheckAll()
  const { setBGPReports, setHostingReports, hostingReports } = useNetworkInventory()
  const [progress, setProgress] = useState(null)
  const requestRef = useRef(null)
  const [mode, setMode] = useState('ip')
  const [query, setQuery] = useState('')
  const [deliveryFilter, setDeliveryFilter] = useState('all')
  const [page, setPage] = useState(1)

  const groups = useMemo(
    () => enrichDeliveryGroups(
      enrichInfrastructureGroups(groupInfrastructureRows(rows, mode), inventory),
      rows, inventory
    ),
    [rows, mode, inventory]
  )
  const filtered = useMemo(
    () => {
      const matching = new Set(filterInfrastructureGroups(groups, query).map(group => group.key))
      const needle = query.trim().toLowerCase()
      return groups.filter(group =>
        matchesDeliveryFilter(group.deliveryIndicators, deliveryFilter, group.deliveryChecked) &&
        (matching.has(group.key) ||
          [...group.labels, ...group.cnameStatuses, ...deliverySearchText(group.deliveryIndicators)]
            .some(value => value.toLowerCase().includes(needle))))
    },
    [groups, query, deliveryFilter]
  )
  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE))
  const currentPage = Math.min(page, totalPages)
  const visible = filtered.slice((currentPage - 1) * PAGE_SIZE, currentPage * PAGE_SIZE)
  const verifiedCount = inventory.filter(item => item.dns).length
  const hostnameCount = new Set(rows.flatMap(row => row.hostnames)).size

  const publicRows = rows.filter(row => row.addressScope === 'Public')
  useAnalysisCheck('network', 'hosting', null, {
    ...summarizeStoredReports(Object.fromEntries(publicRows.map(row => [row.ip, hostingReports[row.ip]]))),
    ...(progress != null ? { status: 'checking' } : {})
  })
  const remaining = publicRows.filter(row =>
    row.routingStatus === 'Not checked' || row.hostingStatus === 'Not checked'
  ).length
  const failures = publicRows.filter(row =>
    row.routingStatus === 'Unavailable' || row.hostingStatus === 'Unavailable'
  ).length
  const nextBatch = selectEnrichmentBatch(rows)
  const retryBatch = selectEnrichmentBatch(rows, true)
  useCheckAllStep('hosting', nextBatch.length || retryBatch.length
    ? () => checkBatch(nextBatch.length ? nextBatch : retryBatch) : null,
    { retry: retryBatch.length ? () => checkBatch(retryBatch) : null, busy: loading || progress != null, skipReason: !publicRows.length ? 'No public IP available' : null })

  useEffect(() => () => {
    requestRef.current?.abort()
    requestRef.current = null
  }, [])

  async function lookup(ip, kind, signal) {
    const routing = kind === 'bgp'
    const setter = routing ? setBGPReports : setHostingReports
    try {
      const data = await apiRequest(
        `/api/network/${kind}/${encodeURIComponent(ip)}`,
        { signal, errorMessage: routing ? 'BGP lookup failed' : 'IPinfo lookup failed' }
      )
      if (normalizeIP(data?.ip) !== ip) throw new Error('Unexpected IP in lookup result.')
      if (routing && (!['observed', 'not_observed', 'unavailable'].includes(data.status) ||
          !Array.isArray(data.origin_asns) ||
          (data.status === 'observed' && (!data.prefix || !data.origin_asns.length)))) {
        throw new Error('Unexpected routing result.')
      }
      if (!routing && (!Object.hasOwn(data, 'provider') || !Object.hasOwn(data, 'asn'))) {
        throw new Error('Unexpected IPinfo result.')
      }
      if (!signal.aborted) setter(previous => ({ ...previous, [ip]: { report: data } }))
    } catch (err) {
      if (!signal.aborted) setter(previous => ({
        ...previous, [ip]: { error: err.message || 'Network lookup failed.' }
      }))
    }
  }

  async function checkBatch(batch) {
    if (requestRef.current || !batch.length) return
    const controller = new AbortController()
    requestRef.current = controller
    setProgress({ done: 0, total: batch.length })

    // At most 2 IPs at once, with at most one request per provider per IP.
    let next = 0
    async function worker() {
      while (!controller.signal.aborted && next < batch.length) {
        const task = batch[next++]
        const requests = []
        if (task.routing) requests.push(lookup(task.ip, 'bgp', controller.signal))
        if (task.hosting) requests.push(lookup(task.ip, 'hosting', controller.signal))
        await Promise.all(requests)
        if (!controller.signal.aborted) setProgress(previous => ({
          ...previous, done: previous.done + 1
        }))
      }
    }

    try {
      await Promise.all([worker(), worker()])
    } finally {
      if (requestRef.current === controller) {
        requestRef.current = null
        setProgress(null)
      }
    }
  }

  return (
    <DomainPanel anchor="network-mapping" title="Infrastructure Mapping" accent="#F2D479">
      <div className="domain-inner-content">
        <p className="panel-description">
          Group the selected domain and DNS-verified subdomains by IP address,
          observed BGP prefix, origin ASN set or known hosting provider.
        </p>

        <div className="info-grid">
          <div className="info-card"><span>Mapped IPs</span><strong>{rows.length}</strong></div>
          <div className="info-card"><span>Mapped Hostnames</span><strong>{hostnameCount}</strong></div>
          <div className="info-card"><span>Hostnames DNS-checked</span><strong>{verifiedCount}/{inventory.length}</strong></div>
        </div>

        {loading && <AnalysisState kind="loading">Loading domain information…</AnalysisState>}

        <p className="data-source">
          <Link to="../discovery" state={state}>Open Discovered Subdomains</Link>
          {' — '}verify DNS or analyze a hostname to update this map automatically.
          Only hosts with address records appear here; unresolved CNAME findings remain
          in the discovery table.
        </p>

        {rows.length > 0 && (
          <>
            <div className="privacy-controls">
              <button type="button" disabled={!!progress || batch?.running || !nextBatch.length}
                onClick={() => checkBatch(nextBatch)}>
                {progress ? `Checking ${progress.done}/${progress.total}…`
                  : nextBatch.length ? `Check network details (${nextBatch.length} IPs)` : 'Network details checked'}
              </button>
              {failures > 0 && (
                <button type="button" disabled={!!progress || batch?.running || !retryBatch.length}
                  onClick={() => checkBatch(retryBatch)}>
                  Retry unavailable ({retryBatch.length})
                </button>
              )}
            </div>
            <p className="data-source" role="status">
              {remaining} public IPs with unchecked details · {failures} with unavailable details.
              Queries use RIPEstat and IPinfo; up to 10 IPs per batch.
            </p>
            <div className="privacy-controls">
              <select
                aria-label="Group infrastructure by"
                value={mode}
                onChange={e => {
                  setMode(e.target.value)
                  setPage(1)
                }}
              >
                {Object.entries(GROUP_MODES).map(([value, label]) => (
                  <option value={value} key={value}>Group by {label}</option>
                ))}
              </select>
              <select aria-label="Filter delivery indicators" value={deliveryFilter}
                onChange={e => { setDeliveryFilter(e.target.value); setPage(1) }}>
                <option value="all">All delivery indicators</option>
                <option value="edge">CDN / edge indicators</option>
                <option value="waf">WAF references / networks</option>
                <option value="cloud">Cloud provider networks</option>
                <option value="none">No matching indicator</option>
                <option value="not_checked">Not checked</option>
              </select>
              <input
                className="subdomain-search"
                placeholder="Filter hosts, labels, IPs, ASNs..."
                aria-label="Filter infrastructure"
                value={query}
                onChange={e => {
                  setQuery(e.target.value)
                  setPage(1)
                }}
              />
            </div>

            <div className="dns-table-wrapper">
              <table>
                <thead>
                  <tr>
                    {mode !== 'ip' && <th>Group</th>}
                    <th>IP Address(es)</th>
                    <th>Hostnames</th>
                    <th>Address Scope</th>
                    <th>BGP Prefix</th>
                    <th>Origin ASN(s)</th>
                    <th>IPinfo Provider / ASN</th>
                    <th>Routing Status</th>
                    <th>CDN / WAF indicators</th>
                  </tr>
                </thead>
                <tbody>
                  {visible.map(group => (
                    <tr key={group.key}>
                      {mode !== 'ip' && <td>{group.label}</td>}
                      <td className="subdomain-ip"><Values values={group.ips} /></td>
                      <td>
                        <Values values={group.hostnames} />
                        {group.labels.map(label => (
                          <span key={label} className="dns-status-badge dns-unverified">{label}</span>
                        ))}
                        {group.cnameStatuses.length > 0 && (
                          <div className="data-source">CNAME: {group.cnameStatuses.join(', ')}</div>
                        )}
                        {group.partialHostnames.length > 0 && (
                          <small className="data-source">
                            Partial DNS results: {group.partialHostnames.length}
                          </small>
                        )}
                      </td>
                      <td><Values values={group.publicScopes} /></td>
                      <td><Values values={group.prefixes} /></td>
                      <td><Values values={group.originAsns} /></td>
                      <td>
                        <Values values={group.providers} />
                        <Values values={group.ipinfoAsns} />
                        {group.hostingErrors.length > 0 && (
                          <details className="data-source">
                            <summary>Lookup error</summary>
                            <Values values={group.hostingErrors} />
                          </details>
                        )}
                      </td>
                      <td>
                        <Values values={group.routingStatuses} />
                        {group.routingErrors.length > 0 && (
                          <details className="data-source">
                            <summary>Lookup error</summary>
                            <Values values={group.routingErrors} />
                          </details>
                        )}
                      </td>
                      <td><DeliveryIndicators indicators={group.deliveryIndicators}
                        empty={group.deliveryChecked ? 'No matching indicator' : 'Not checked'} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {filtered.length === 0 && <p className="pending">No matching groups.</p>}

            {totalPages > 1 && (
              <div className="pagination infrastructure-mapping-pagination">
                <button
                  type="button"
                  className="pagination-arrow pagination-prev"
                  aria-label="Previous page"
                  disabled={currentPage === 1}
                  onClick={() => setPage(currentPage - 1)}
                />
                <span className="pagination-counter">
                  <input key={currentPage} className="page-input" aria-label="Go to mapping page"
                    type="text" inputMode="numeric" defaultValue={currentPage}
                    onFocus={e => e.target.select()}
                    onBlur={e => {
                      const number = Number(e.target.value)
                      const value = Number.isInteger(number) && e.target.value.trim()
                        ? Math.max(1, Math.min(number, totalPages)) : currentPage
                      e.target.value = value
                      setPage(value)
                    }}
                    onKeyDown={e => {
                      if (e.key === 'Enter') {
                        e.preventDefault()
                        e.target.blur()
                      }
                    }} />
                  <span>/{totalPages}</span>
                </span>
                <button
                  type="button"
                  className="pagination-arrow pagination-next"
                  aria-label="Next page"
                  disabled={currentPage === totalPages}
                  onClick={() => setPage(currentPage + 1)}
                />
              </div>
            )}

            <p className="data-source">{filtered.length} matching groups</p>
            {exportData && (
              <>
                <ExportButtons name={exportData.json.domain + '-network-mapping'}
                  data={exportData.json} rows={exportData.csv} disabled={!rows.length} />
                <p className="data-source">Export includes all collected IP mappings across pages and filters.</p>
              </>
            )}
          </>
        )}

        <p className="data-source">
          Only collected DNS and exact-IP routing/hosting observations are shown.
          Use Check network details to enrich public IPs in batches. Unknown groups are kept
          separate; IPinfo ASN is not assumed to be a BGP origin. Wildcard-like
          DNS answers may appear and do not establish distinct services.
          CDN/WAF labels describe DNS service references or IP network affiliations.
          They do not establish that a CDN or WAF is active; no match is not proof of absence.
        </p>
      </div>
    </DomainPanel>
  )
}

export default InfrastructureMapping
