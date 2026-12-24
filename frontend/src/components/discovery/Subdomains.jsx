import APIOutcomeNotice from '../shared/APIOutcomeNotice'
import { useEffect, useRef, useState } from 'react'
import { Link, useLocation } from 'react-router'
import ErrorNotice from '../shared/ErrorNotice'
import { ExportButtons } from '../shared/ExportButtons'
import { buildHostExport } from '../../utils/resultExport'
import DeliveryIndicators from '../shared/DeliveryIndicators'
import {
  hostDeliveryIndicators, matchesDeliveryFilter, deliverySearchText
} from '../../utils/deliveryIndicators'
import { apiRequest } from '../../api/client'
import { useNetworkInventory } from '../../hooks/useNetworkInventory'
import {
  useWildcardDNS, matchesWildcard, WILDCARD_STATUSES
} from '../../hooks/useWildcardDNS'
import {
  buildHostInventory, CNAME_STATUSES, filterHosts, inScope, normalizeHostname
} from '../../utils/hostInventory'

import {
  DNS_BATCH_SIZE, collectDNSUpdates, selectPendingDNSHostnames,
  runDNSVerification
} from '../../utils/dnsVerification'

const PAGE_SIZE = DNS_BATCH_SIZE

function dnsTone(status) {
  if (status === 'Resolved') return 'dns-resolved'
  if (status === 'NXDOMAIN') return 'dns-nxdomain'
  if (['Timeout', 'Unknown'].includes(status)) return 'dns-unknown'
  return 'dns-unverified'
}

function CNAMEEvidence({ report, error }) {
  if (error) return <small className="dns-record-error">{error}</small>
  if (!report) return <span className="dns-status-badge dns-unverified">Not checked</span>
  const [label, tone] = CNAME_STATUSES[report.status]

  return (
    <>
      <span className={'dns-status-badge ' + tone}>{label}</span>
      <details>
        <summary>DNS evidence</summary>
        {report.note && <p className="data-source">{report.note}</p>}
        {report.cname_chain.map((hop, index) => (
          <div key={index} className="data-source" style={{ overflowWrap: 'anywhere' }}>
            {hop.hostname} → {hop.target}
          </div>
        ))}
        {report.resolvers.map(item => (
          <div key={item.resolver} className="data-source" style={{ overflowWrap: 'anywhere' }}>
            {item.resolver}: {item.terminal} — {item.error || item.status}
            {report.status === 'inconclusive' && item.chain.map((hop, index) => (
              <div key={index}>{hop.hostname} → {hop.target}</div>
            ))}
          </div>
        ))}
        {report.checked_at && <small className="data-source">
          Checked: {new Date(report.checked_at).toLocaleString()}
        </small>}
      </details>
    </>
  )
}

function Subdomains({ domain }) {
  const { state } = useLocation()
  const scope = normalizeHostname(domain)
  const {
    discovery, setDiscovery, manualHostnames, setManualHostnames,
    verification, setVerification, cnameReports, setCnameReports
  } = useNetworkInventory()
  const [search, setSearch] = useState('')
  const [filter, setFilter] = useState('all')
  const [page, setPage] = useState(1)
  const [busy, setBusy] = useState(null)
  const [bulkProgress, setBulkProgress] = useState(null)
  const stopBulkRef = useRef(false)
  const [error, setError] = useState(null)
  const [manual, setManual] = useState('')
  const requestRef = useRef(null)
  const wildcard = useWildcardDNS(scope)

  useEffect(() => {
    if (discovery?.domain === scope) return
    const controller = new AbortController()

    async function fetchSubdomains() {
      try {
        const data = await apiRequest(
          `/api/subdomains/${encodeURIComponent(scope)}`,
          { signal: controller.signal, errorMessage: 'Subdomain lookup failed' }
        )
        if (data?.domain !== scope || !Array.isArray(data.subdomains)) {
          throw new Error('Unexpected Subfinder scope or response.')
        }
        if (!controller.signal.aborted) setDiscovery({ domain: scope, data })
      } catch (err) {
        if (!controller.signal.aborted) setDiscovery({ domain: scope, error: err.message })
      }
    }

    fetchSubdomains()
    return () => controller.abort()
  }, [scope, discovery, setDiscovery])

  useEffect(() => () => {
    requestRef.current?.abort()
    requestRef.current = null
  }, [scope])

  const current = discovery?.domain === scope ? discovery : null
  const rows = buildHostInventory(scope, current?.data?.subdomains, manualHostnames,
    verification, cnameReports)
  const withDelivery = rows.map(row => ({
    ...row, deliveryIndicators: hostDeliveryIndicators(row)
  }))
  const exportData = buildHostExport(scope, withDelivery)
  const needle = search.trim().toLowerCase()
  const filtered = filterHosts(withDelivery, '', filter).filter(row =>
    matchesDeliveryFilter(row.deliveryIndicators, filter) &&
    (filterHosts([row], search).length > 0 ||
      deliverySearchText(row.deliveryIndicators).some(value => value.toLowerCase().includes(needle))))
  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE))
  const currentPage = Math.min(page, totalPages)
  const visible = filtered.slice((currentPage - 1) * PAGE_SIZE, currentPage * PAGE_SIZE)
  const checked = rows.filter(row => row.dns).map(row => row.dns)
  const cnameCount = rows.filter(row => row.cname).length
  const resolvedCount = checked.filter(item => item.status === 'Resolved').length
  const danglingCount = rows.filter(row => row.cname?.status === 'potential_dangling').length
  const disabled = Boolean(busy) || wildcard.loading
  const pendingDNS = selectPendingDNSHostnames(rows, scope)
  const bulkRunning = busy === 'all'
  const bulkStopping = bulkProgress?.status === 'stopping'

  async function verifyDNS(hostnames, signal) {
    const data = await apiRequest(`/api/subdomains/${encodeURIComponent(scope)}/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ hostnames }),
      signal, keepReport: true, errorMessage: 'DNS verification failed'
    })
    const updates = collectDNSUpdates(hostnames, data)
    if (signal.aborted) return 0
    setVerification(previous => ({ ...previous, ...updates }))
    return Object.keys(updates).length
  }

  async function verifyAllDNS() {
    if (requestRef.current || wildcard.loading || !current || !pendingDNS.length) return
    const controller = new AbortController()
    const hostnames = [...pendingDNS]
    requestRef.current = controller
    stopBulkRef.current = false
    setBusy('all')
    setError(null)
    setBulkProgress({ status: 'running', processed: 0, total: hostnames.length })

    try {
      const result = await runDNSVerification({
        hostnames,
        verifyBatch: verifyDNS,
        signal: controller.signal,
        shouldStop: () => stopBulkRef.current,
        onProgress: progress => {
          if (requestRef.current !== controller || controller.signal.aborted) return
          setBulkProgress(previous => ({
            ...previous, ...progress
          }))
        }
      })
      if (requestRef.current !== controller || controller.signal.aborted) return
      setBulkProgress(result)
      if (result.error) setError(result.error)
    } finally {
      if (requestRef.current === controller) {
        requestRef.current = null
        setBusy(null)
      }
    }
  }

  function cancelBulkDNS() {
    if (!bulkRunning || !requestRef.current || stopBulkRef.current) return
    stopBulkRef.current = true
    setBulkProgress(previous => ({ ...previous, status: 'stopping' }))
  }

  async function inspectCNAME(hostname, signal) {
    try {
      const query = new URLSearchParams({ hostname })
      const data = await apiRequest(
        `/api/dangling-dns/${encodeURIComponent(scope)}?${query}`,
        { signal, keepReport: true, errorMessage: 'CNAME inspection failed' }
      )
      if (data?.hostname !== hostname || data.domain !== scope ||
          !Object.hasOwn(CNAME_STATUSES, data.status) ||
          !Array.isArray(data.cname_chain) || !Array.isArray(data.resolvers) ||
          data.resolvers.some(item => !Array.isArray(item.chain))) {
        throw new Error('Unexpected DNS audit result.')
      }
      if (!signal.aborted) setCnameReports(previous => ({
        ...previous, [hostname]: { report: data }
      }))
    } catch (err) {
      if (!signal.aborted) setCnameReports(previous => ({
        ...previous, [hostname]: { error: err.message || 'CNAME inspection failed.' }
      }))
    }
  }

  // Page DNS checks stay bounded at 15. Host analysis adds just one CNAME audit.
  async function analyze(names, includeCNAME = false) {
    if (requestRef.current || wildcard.loading) return
    const hostnames = [...new Set(names.map(normalizeHostname))]
      .filter(name => name !== scope && inScope(name, scope)).slice(0, PAGE_SIZE)
    if (!hostnames.length || (includeCNAME && hostnames.length !== 1)) return

    const controller = new AbortController()
    requestRef.current = controller
    setBusy(includeCNAME ? hostnames[0] : 'page')
    setError(null)

    const dnsTask = verifyDNS(hostnames, controller.signal).then(received => {
      if (!controller.signal.aborted && received !== hostnames.length) {
        setError('Some DNS verification results were missing.')
      }
    }).catch(err => {
      if (!controller.signal.aborted) setError(err.message)
    })
    try {
      await Promise.all([
        dnsTask,
        includeCNAME ? inspectCNAME(hostnames[0], controller.signal) : Promise.resolve()
      ])
    } finally {
      if (requestRef.current === controller) {
        requestRef.current = null
        setBusy(null)
      }
    }
  }

  function addKnownHostname(event) {
    event.preventDefault()
    if (disabled) return
    const name = normalizeHostname(manual)
    if (name === scope || !inScope(name, scope)) {
      setError('Enter a subdomain belonging to the investigation scope.')
      return
    }
    setManualHostnames(previous => [...new Set([...previous, name])])
    setManual('')
    setSearch(name)
    setFilter('all')
    setPage(1)
    analyze([name], true)
  }

  return (
    <div className="subdomain-content">
      <div className="section-heading">
        <span className="status-count">{rows.length} subdomains</span>
      </div>
      <p className="panel-description">
        Verify DNS to populate Infrastructure Mapping. Verify all DNS works across every page
        and skips completed results. Analyze a hostname to also check its CNAME chain.
      </p>
      {scope !== current?.data?.registered_domain && current?.data?.recursive && (
        <p className="data-source">Nested scope uses recursive-capable Subfinder providers only; coverage can differ from registered-domain discovery.</p>
      )}
      {!current && <p className="pending">Discovering subdomains using Subfinder...</p>}
      <APIOutcomeNotice report={current?.data} />
      {(current?.error || current?.data?.error) && (
        <ErrorNotice message={current.error || current.data.error} />
      )}
      {current?.data?.truncated && <p className="pending">Discovery results are limited.</p>}

      <div className="subdomain-controls" style={{ flexWrap: 'wrap' }}>
        <input className="subdomain-search" aria-label="Filter hostnames"
          placeholder="Filter hostnames, labels, IPs or CDN providers..." value={search}
          disabled={disabled && !bulkRunning}
          onChange={e => { setSearch(e.target.value); setPage(1) }} />
        <select aria-label="Filter inventory" value={filter} disabled={disabled && !bulkRunning}
          onChange={e => { setFilter(e.target.value); setPage(1) }}>
          <option value="all">All hostnames</option>
          <option value="interesting">Interesting names</option>
          <option value="resolved">Resolved</option>
          <option value="edge">CDN / edge references</option>
          <option value="waf">WAF service references</option>
          <option value="dangling">Potential dangling CNAME</option>
          <option value="unchecked">Missing DNS or CNAME result</option>
        </select>
        <button type="button" className="verify-button"
          disabled={disabled || !current || !pendingDNS.length}
          onClick={verifyAllDNS}>
          {bulkRunning ? 'Verifying all DNS…' : 'Verify all DNS'}
        </button>
        <button type="button" className="verify-button"
          disabled={disabled || !visible.length}
          onClick={() => analyze(visible.map(row => row.hostname))}>
          {busy === 'page' ? 'Verifying…' : 'Verify page DNS'}
        </button>
        <button type="button" className="verify-button" onClick={wildcard.check}
          disabled={disabled}>
          {wildcard.loading ? 'Checking wildcard…' : 'Check wildcard DNS'}
        </button>
      </div>

      {current && rows.length > 0 && (
        <p className="data-source">
          {rows.length - pendingDNS.length}/{rows.length} complete DNS results ·{' '}
          {pendingDNS.length} unchecked or incomplete.
        </p>
      )}
      {bulkProgress && (
        <div style={{ margin: '12px 0 20px' }}>
          <div className="subdomain-controls" style={{ justifyContent: 'space-between' }}>
            <span role="status">
              {bulkProgress.status === 'running' ? 'Verifying DNS'
                : bulkProgress.status === 'stopping' ? 'Stopping after current batch'
                : bulkProgress.status === 'cancelled' ? 'Verification cancelled'
                : bulkProgress.status === 'failed' ? 'Verification paused'
                : 'Verification finished'}
              {' — '}{bulkProgress.processed}/{bulkProgress.total} results received
            </span>
            {bulkRunning && (
              <button type="button" className="subdomain-cname-action"
                disabled={bulkStopping} onClick={cancelBulkDNS}>
                {bulkStopping ? 'Stopping…' : 'Cancel'}
              </button>
            )}
          </div>
          <progress aria-label="Bulk DNS verification progress"
            value={bulkProgress.processed} max={Math.max(1, bulkProgress.total)}
            style={{ width: '100%', height: '8px', accentColor: '#66D9C7' }} />
          <p className="data-source">
            {bulkRunning
              ? 'Results appear as each batch finishes. Cancel stops after the current batch.'
              : 'Collected results are retained. Verify all DNS retries only unchecked or incomplete hostnames.'}
          </p>
        </div>
      )}

      <details>
        <summary>Check a known subdomain</summary>
        <form className="subdomain-controls" onSubmit={addKnownHostname}>
          <input className="subdomain-search" aria-label="Known subdomain"
            placeholder={'app.' + scope} value={manual}
            disabled={disabled} onChange={e => setManual(e.target.value)} />
          <button className="verify-button" type="submit" disabled={disabled || !manual.trim()}>
            Add and analyze
          </button>
        </form>
      </details>

      {wildcard.error && <ErrorNotice message={wildcard.error} />}

      {wildcard.loading && (
        <p className="pending">Checking DNS responses for synthetic names...</p>
      )}

      {wildcard.report && (
        <div>
          <span className={`dns-status-badge ${WILDCARD_STATUSES[wildcard.report.status][1]}`}>
            {WILDCARD_STATUSES[wildcard.report.status][0]}
          </span>
          <p className="data-source">{wildcard.report.note}</p>
          <p className="data-source">
            Checked: {new Date(wildcard.report.checked_at).toLocaleString()}
            {' · '}DNS cache: {wildcard.report.cache_ttl / 60} min
          </p>
          {wildcard.report.signature && (
            <p className="data-source">
              Signature: {[
                ...wildcard.report.signature.ipv4,
                ...wildcard.report.signature.ipv6
              ].join(', ')}
              {' · '}
              {checked.filter(item =>
                matchesWildcard(item.domain, item, wildcard.report)
              ).length} verified wildcard matches
            </p>
          )}
          {wildcard.report.resolvers.length > 0 && (
            <details>
              <summary>DNS samples</summary>
              <div className="dns-table-wrapper">
                <table>
                  <thead>
                    <tr>
                      <th>Resolver</th>
                      <th>Synthetic hostname</th>
                      <th>Status</th>
                      <th>IPv4</th>
                      <th>IPv6</th>
                    </tr>
                  </thead>
                  <tbody>
                    {wildcard.report.resolvers.flatMap(item =>
                      item.samples.map(sample => (
                        <tr key={item.resolver + ':' + sample.hostname}>
                          <td>{item.resolver}</td>
                          <td>{sample.hostname}</td>
                          <td>{sample.status.replaceAll('_', ' ')}</td>
                          <td>{sample.ipv4.join(', ') || '—'}</td>
                          <td>{sample.ipv6.join(', ') || '—'}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </details>
          )}
        </div>
      )}

      {error && <ErrorNotice message={error} />}
      {busy && !bulkRunning && <p className="pending" role="status">
        {busy === 'page' ? 'Verifying visible DNS records…' : 'Analyzing ' + busy + '…'}
      </p>}

      <div className="dns-verification-summary">
        <div className="info-card"><span>DNS checked</span><strong>{checked.length}/{rows.length}</strong></div>
        <div className="info-card"><span>Resolved</span><strong>{resolvedCount}</strong></div>
        <div className="info-card"><span>Potential dangling CNAMEs</span><strong>{danglingCount}</strong></div>
      </div>
      <p className="data-source">
        {cnameCount}/{rows.length} CNAME checks complete or inconclusive ·{' '}
        <Link to="../network" state={state}>View Infrastructure Mapping →</Link>
      </p>

      <div className="dns-table-wrapper">
        <table className="subdomain-table">
          <thead><tr>
            <th>Hostname / Labels</th><th>DNS status</th><th>IPv4</th><th>IPv6</th>
            <th>CNAME indicator</th><th>Action</th>
          </tr></thead>
          <tbody>
            {visible.map(row => {
              const info = row.dns
              const status = info?.status || 'Unverified'
              const nonPublic = Array.isArray(info?.public_addresses) &&
                [...(info.ipv4 || []), ...(info.ipv6 || [])].some(
                  ip => !info.public_addresses.includes(ip)
                )
              return (
                <tr key={row.hostname}>
                  <td>
                    <div className="subdomain-name">{row.hostname}</div>
                    {row.labels.map(label => <span key={label} className="dns-status-badge dns-unverified">{label}</span>)}
                    <div className="data-source">{row.source}</div>
                  </td>
                  <td>
                    <span className={'dns-status-badge ' + dnsTone(status)}>{status}</span>
                    {nonPublic && <div><span className="dns-status-badge dns-unknown">Non-public address</span></div>}
                    {matchesWildcard(row.hostname, info, wildcard.report) && (
                      <div><span className="dns-status-badge dns-unknown">Wildcard match</span></div>
                    )}
                    {Object.entries(info?.errors || {}).map(([type, message]) => (
                      <small className="dns-record-error" key={type}>{type}: {message}</small>
                    ))}
                  </td>
                  <td className="subdomain-ip">{info?.ipv4?.join('\n') || '—'}</td>
                  <td className="subdomain-ip">{info?.ipv6?.join('\n') || '—'}</td>
                  <td>
                    <CNAMEEvidence report={row.cname} error={row.cnameError} />
                    {row.deliveryIndicators.length > 0 && (
                      <DeliveryIndicators indicators={row.deliveryIndicators} />
                    )}
                  </td>
                  <td>
                    <button className="subdomain-cname-action" type="button"
                      disabled={disabled} onClick={() => analyze([row.hostname], true)}
                      aria-label={`Analyze ${row.hostname}`}>
                      {busy === row.hostname ? 'Checking…' : row.cname ? 'Recheck' : 'Analyze'}
                    </button>
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
      {current && !filtered.length && <p className="pending">No matching hostnames found.</p>}

      {filtered.length > 0 && (

        <div className="pagination">
          <button
            type="button"
            className="pagination-arrow pagination-prev"
            aria-label="Previous page"
            title="Previous page"
            disabled={currentPage === 1}
            onClick={() => setPage(currentPage - 1)}
          />

          <div className="pagination-counter">
            <input
              key={currentPage}
              className="page-input"
              type="text"
              inputMode="numeric"
              aria-label="Go to page"
              defaultValue={currentPage}
              onFocus={(e) => e.target.select()}
              onBlur={(e) => {
                const value = Number(e.target.value)
                const nextPage =
                  Number.isInteger(value) && e.target.value.trim()
                    ? Math.max(1, Math.min(value, totalPages))
                    : currentPage

                e.target.value = nextPage
                setPage(nextPage)
              }}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault()
                  e.target.blur()
                }
              }}
            />
            <span>/{totalPages}</span>
          </div>

          <button
            type="button"
            className="pagination-arrow pagination-next"
            aria-label="Next page"
            title="Next page"
            disabled={currentPage === totalPages}
            onClick={() => setPage(currentPage + 1)}
          />
        </div>
      )}

      <ExportButtons name={scope + '-host-inventory'}
        data={exportData.json} rows={exportData.csv} disabled={!rows.length} />
      <p className="data-source">Export includes all collected host rows across pages and filters.</p>

      <p className="data-source">
        Name labels are heuristics, not evidence of exposed services. CNAME findings are DNS-only:
        a dangling target does not establish exploitability. Delivery indicators use observed DNS aliases.
        They do not prove active CDN or WAF protection. No HTTP requests are made by this check.
      </p>
    </div>
  )
}

export default Subdomains
