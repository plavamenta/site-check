import { canImportObservation } from '../../utils/analysisRequestIdentity'
import { hostEvidence, EVIDENCE_LABELS } from '../../utils/discoveryResearch'
import { useReportRun } from '../../hooks/useReportRun'
import { useCheckAll, useCheckAllStep } from '../../hooks/useCheckAll'
import { useAnalysisCheck } from '../../hooks/useAnalysisStatus'
import AnalysisState from '../shared/AnalysisState'
import { lastAnalysisTime, reportStatus, summarizeStoredReports } from '../../utils/analysisStatus'
import { needsRetry } from '../../utils/retry'
import APIOutcomeNotice from '../shared/APIOutcomeNotice'
import { useEffect, useMemo, useRef, useState } from 'react'
import { Link, useLocation } from 'react-router'
import ErrorNotice from '../shared/ErrorNotice'
import OpenAnalysisLink from '../shared/OpenAnalysisLink'
import { buildHostExport, toCSV } from '../../utils/resultExport'
import { saveFile } from '../../utils/saveFile'
import { loadDiscoveryInventory } from '../../api/subdomains'
import { useSubdomainDiscovery } from '../../hooks/useSubdomainDiscovery'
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
  buildHostInventory, buildCollectedHostInventory, CNAME_STATUSES, filterHosts, inScope, normalizeHostname
} from '../../utils/hostInventory'

import {
  DNS_BATCH_SIZE, collectDNSUpdates, selectPendingDNSHostnames,
  runDNSVerification, needsDNSVerification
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

function Subdomains({ domain, marked = [], onMark }) {
  const { state } = useLocation()
  const scope = normalizeHostname(domain)
  const {
    discovery, setDiscovery, discoverySources, setDiscoverySources,
    manualHostnames, setManualHostnames, verification, setVerification, cnameReports, setCnameReports
  } = useNetworkInventory()
  const [search, setSearch] = useState('')
  const [filter, setFilter] = useState('all')
  const [page, setPage] = useState(1)
  const [provider, setProvider] = useState('')
  const [hideDynamic, setHideDynamic] = useState(false)
  const [refreshVersion, setRefreshVersion] = useState(0)
  const [busy, setBusy] = useState(null)
  const [bulkProgress, setBulkProgress] = useState(null)
  const stopBulkRef = useRef(false)
  const [error, setError] = useState(null)
  const [manual, setManual] = useState('')
  const requestRef = useRef(null)
  const transfer = useReportRun()?.transfer
  const importedDiscovery = transfer?.scope === scope ? transfer.discovery : null
  const [seenDiscovery, setSeenDiscovery] = useState(null)
  if (seenDiscovery !== importedDiscovery && !busy) {
    setSeenDiscovery(importedDiscovery)
    if (canImportObservation(importedDiscovery)) {
      setHideDynamic(true); setSearch(''); setProvider(''); setFilter('all'); setPage(1); setRefreshVersion(0)
    }
  }
  const wildcard = useWildcardDNS(scope)

  const localMode = !['all', 'interesting'].includes(filter)
  const query = { search: search.trim(), provider, hideDynamic, interesting: filter === 'interesting' }
  const discoveryPage = useSubdomainDiscovery(scope, discovery, setDiscovery, {
    enabled: !localMode, page, ...query, refreshVersion
  })
  const report = discoveryPage.report
  const remote = discoveryPage.data

  useEffect(() => () => {
    requestRef.current?.abort()
    requestRef.current = null
  }, [scope])

  const collected = useMemo(() => buildCollectedHostInventory(
    scope, manualHostnames, verification, cnameReports, discoverySources
  ).map(row => ({ ...row, deliveryIndicators: hostDeliveryIndicators(row) })),
  [scope, manualHostnames, verification, cnameReports, discoverySources])

  const needle = search.trim().toLowerCase()
  const filtered = filterHosts(collected, '', filter).filter(row =>
    (!provider || row.providers.includes(provider)) &&
    (!hideDynamic || !row.dynamic) &&
    matchesDeliveryFilter(row.deliveryIndicators, filter) &&
    (filterHosts([row], search).length > 0 ||
      deliverySearchText(row.deliveryIndicators).some(value => value.toLowerCase().includes(needle))))
  const totalPages = localMode ? Math.max(1, Math.ceil(filtered.length / PAGE_SIZE)) : remote?.total_pages || 1
  const currentPage = localMode ? Math.min(page, totalPages) : remote?.page || 1
  const visible = localMode
    ? filtered.slice((currentPage - 1) * PAGE_SIZE, currentPage * PAGE_SIZE)
    : buildHostInventory(scope, remote?.subdomains, [], verification, cnameReports, remote?.details)
      .map(row => ({ ...row, deliveryIndicators: hostDeliveryIndicators(row) }))
  const matchingCount = localMode ? filtered.length : remote?.total_matching || 0
  const checked = collected.filter(row => row.dns).map(row => row.dns)
  const cnameCount = collected.filter(row => row.cname).length
  const resolvedCount = checked.filter(item => item.status === 'Resolved').length
  const danglingCount = collected.filter(row => row.cname?.status === 'potential_dangling').length
  const batch = useCheckAll()
  const disabled = Boolean(busy) || wildcard.loading || discoveryPage.refreshing || batch?.running
  const bulkRunning = busy === 'all'
  const bulkStopping = bulkProgress?.status === 'stopping'
  const loadingPage = !localMode && discoveryPage.loading

  const discovering = discoveryPage.refreshing || (!report && discoveryPage.loading)
  useAnalysisCheck('discovery', 'subfinder', report, { loading: discovering, error: discoveryPage.error, detail: report ? report.total_found + ' hostnames' + (discoveryPage.error ? ' · previous snapshot' : '') : null })
  const dnsIncomplete = checked.some(item => !['Resolved', 'NXDOMAIN', 'No A/AAAA'].includes(item.status) || Object.keys(item.errors || {}).length)
  const checkable = collected.filter(row => row.hostname !== scope)
  const unverified = checkable.filter(row => !row.dns).length
  useAnalysisCheck('discovery', 'verification', null, {
    status: busy && !['export', 'batch-cname'].includes(busy) ? 'checking' : checked.length ? (dnsIncomplete ? 'partial' : unverified ? 'started' : 'observed') : error ? 'error' : 'not_checked',
    reason: dnsIncomplete ? 'Some DNS lookups timed out or failed.' : undefined,
    checkedAt: lastAnalysisTime(checked.map(item => item.verified_at || item.checked_at)),
    detail: checked.length ? checked.length + ' checked · ' + resolvedCount + ' resolved' + (unverified ? ' · ' + unverified + ' not checked' : '') : null
  })
  useAnalysisCheck('discovery', 'wildcard', wildcard.report, { loading: wildcard.loading, error: wildcard.error, failure: wildcard.failure })
  const cnameSummary = summarizeStoredReports(cnameReports, checkable.length)
  useAnalysisCheck('discovery', 'cname', null, { ...cnameSummary, ...(busy && !['all', 'page', 'export'].includes(busy) ? { status: 'checking' } : {}), detail: cnameSummary.detail || (cnameCount ? cnameCount + ' inspected' : null) })

  // Check all is deliberately limited to the currently displayed page.
  const visibleNames = visible.map(row => row.hostname)
  useCheckAllStep('subfinder', null, { retry: () => setRefreshVersion(version => version + 1), busy: loadingPage || discovering,
    skipReason: !report || discoveryPage.error ? (discoveryPage.error || 'No discovery snapshot') : null })
  const failedDNS = checkable.filter(row => row.dns && needsDNSVerification(row)).map(row => row.hostname)
  const failedCNAME = checkable.filter(row => needsRetry(row.cname && reportStatus(row.cname))).map(row => row.hostname)
  useCheckAllStep('verification', () => analyze(visibleNames), { retry: () => analyze(failedDNS.length ? failedDNS : visibleNames), busy: Boolean(busy) || loadingPage || wildcard.loading,
    skipReason: !visibleNames.length ? 'No visible hostnames' : null })
  useCheckAllStep('wildcard', wildcard.check, { retry: wildcard.check, busy: wildcard.loading || Boolean(busy) })
  useCheckAllStep('cname', () => inspectVisibleCNAME(visibleNames), { retry: () => inspectVisibleCNAME(failedCNAME.length ? failedCNAME : visibleNames), busy: Boolean(busy) || loadingPage || wildcard.loading,
    skipReason: !visibleNames.length ? 'No visible hostnames' : null })

  async function inspectVisibleCNAME(names) {
    if (requestRef.current || wildcard.loading) return
    const hostnames = [...new Set(names.map(normalizeHostname))]
      .filter(name => name !== scope && inScope(name, scope)).slice(0, PAGE_SIZE)
    if (!hostnames.length) return
    const controller = new AbortController()
    requestRef.current = controller
    setBusy('batch-cname')
    rememberSources(hostnames, remote?.details || discoverySources)
    try {
      for (const name of hostnames) {
        if (controller.signal.aborted) break
        await inspectCNAME(name, controller.signal)
      }
    } finally {
      if (requestRef.current === controller) {
        requestRef.current = null
        setBusy(null)
      }
    }
  }

  function rememberSources(names, details) {
    const entries = names.filter(name => Object.hasOwn(details || {}, name))
      .map(name => [name, details[name]])
    if (entries.length) setDiscoverySources(previous => ({
      ...previous, ...Object.fromEntries(entries)
    }))
  }

  function refreshDiscovery() {
    if (requestRef.current || wildcard.loading) return
    setFilter('all')
    setProvider('')
    setPage(1)
    setError(null)
    setBulkProgress(null)
    setRefreshVersion(previous => previous + 1)
  }

  async function verifyDNS(hostnames, signal, details = {}) {
    const data = await apiRequest(`/api/subdomains/${encodeURIComponent(scope)}/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ hostnames }),
      signal, keepReport: true, errorMessage: 'DNS verification failed'
    })
    const updates = collectDNSUpdates(hostnames, data)
    if (signal.aborted) return 0
    setVerification(previous => ({ ...previous, ...updates }))
    rememberSources(Object.keys(updates), details)
    return Object.keys(updates).length
  }

  async function verifyAllDNS() {
    if (requestRef.current || wildcard.loading || loadingPage || !matchingCount) return
    if (matchingCount > 1000 && !globalThis.confirm(
      `Verify up to ${matchingCount.toLocaleString()} hostnames? This can take a long time and generate many DNS requests. Use search or filters to narrow the selection.`
    )) return
    const controller = new AbortController()
    requestRef.current = controller
    stopBulkRef.current = false
    setBusy('all')
    setError(null)
    setBulkProgress({ status: 'preparing', processed: 0, total: matchingCount })

    try {
      let candidates = filtered
      let details = discoverySources
      if (!localMode) {
        const snapshot = await loadDiscoveryInventory(scope, {
          snapshotId: remote.snapshot_id, filters: query, signal: controller.signal,
          shouldStop: () => stopBulkRef.current
        })
        if (!snapshot) {
          if (!controller.signal.aborted) setBulkProgress({ status: 'cancelled', processed: 0, total: matchingCount })
          return
        }
        details = snapshot.details
        candidates = buildHostInventory(scope, snapshot.names, [], verification, cnameReports, details)
      }
      if (controller.signal.aborted) return
      const pending = selectPendingDNSHostnames(candidates, scope)
      setBulkProgress({ status: 'running', processed: 0, total: pending.length })
      const result = await runDNSVerification({
        hostnames: pending,
        verifyBatch: (names, signal) => verifyDNS(names, signal, details),
        signal: controller.signal,
        shouldStop: () => stopBulkRef.current,
        onProgress: progress => {
          if (requestRef.current !== controller || controller.signal.aborted) return
          setBulkProgress(previous => ({ ...previous, ...progress }))
        }
      })
      if (requestRef.current !== controller || controller.signal.aborted) return
      setBulkProgress(result)
      if (result.error) setError(result.error)
    } catch (error) {
      if (!controller.signal.aborted) {
        setError(error.message || 'Unable to load discovery snapshot.')
        setBulkProgress({ status: 'failed', processed: 0, total: matchingCount })
      }
    } finally {
      if (requestRef.current === controller) {
        requestRef.current = null
        setBusy(null)
      }
    }
  }

  async function exportInventory(format) {
    if (requestRef.current || (!report && !collected.length)) return
    const controller = new AbortController()
    requestRef.current = controller
    setBusy('export')
    setError(null)
    try {
      let inventory = collected
      if (report) {
        const snapshot = await loadDiscoveryInventory(scope, {
          snapshotId: report.snapshot_id, signal: controller.signal
        })
        if (!snapshot || controller.signal.aborted) return
        const rows = buildHostInventory(scope, snapshot.names, manualHostnames,
          verification, cnameReports, { ...discoverySources, ...snapshot.details })
        const seen = new Set(rows.map(row => row.hostname))
        inventory = [
          ...rows.map(row => ({ ...row, deliveryIndicators: hostDeliveryIndicators(row) })),
          ...collected.filter(row => !seen.has(row.hostname))
        ]
      }
      if (controller.signal.aborted) return
      const { json, csv } = buildHostExport(scope, inventory)
      if (report) json.discovery_snapshot = {
        id: report.snapshot_id, checked_at: report.api.checked_at,
        total_found: report.total_found, retained_count: report.retained_count,
        truncated: report.truncated
      }
      saveFile(scope + '-host-inventory.' + format,
        format === 'json' ? JSON.stringify(json, null, 2) : '\uFEFF' + toCSV(csv),
        format === 'json' ? 'application/json' : 'text/csv;charset=utf-8')
    } catch (error) {
      if (!controller.signal.aborted) setError(error.message || 'Inventory export failed.')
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

    const details = remote?.details || discoverySources
    rememberSources(hostnames, details)
    const dnsTask = verifyDNS(hostnames, controller.signal, details).then(received => {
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
    setProvider('')
    setHideDynamic(false)
    setFilter('collected')
    setPage(1)
    analyze([name], true)
  }

  return (
    <div className="subdomain-content">
      <div className="section-heading discovery-header">
        <span className="status-count">{report ? report.total_found.toLocaleString() : '—'} discovered</span>
        <button type="button" className="verify-button" disabled={disabled || loadingPage}
          onClick={refreshDiscovery}>Refresh discovery</button>
      </div>
      <p className="panel-description">
        Search the entire cached discovery snapshot. Names without the dynamic label appear first.
        Verify DNS to populate Infrastructure Mapping; bulk verification uses the current selection.
      </p>
      {report?.recursive && (
        <p className="data-source">Nested scope uses recursive-capable Subfinder providers only; coverage can differ from registered-domain discovery.</p>
      )}
      {report && (
        <>
          <p className="data-source">
            Checked: {new Date(report.api.checked_at).toLocaleString()} · {report.api.cached ? 'Cached snapshot' : 'Live result'}
            {' · '}{report.retained_count.toLocaleString()} retained · {report.dynamic_count.toLocaleString()} dynamic names
          </p>
          <APIOutcomeNotice report={report} />
          {report.truncated && <p className="pending">The retained snapshot limit was reached; some discovered names are not available.</p>}
          <details className="discovery-sources">
            <summary>Discovery sources ({Object.keys(report.source_counts).length})</summary>
            <div className="discovery-source-list">
              {Object.entries(report.source_counts).sort((a, b) => b[1] - a[1]).map(([source, count]) => (
                <button type="button" key={source} className="discovery-source-button"
                  disabled={disabled} aria-pressed={provider === source}
                  onClick={() => { setProvider(provider === source ? '' : source); setFilter('all'); setPage(1) }}>
                  <span>{source}</span><strong>{count.toLocaleString()}</strong>
                </button>
              ))}
            </div>
            <p className="data-source">Counts cover retained names; one name may have multiple sources.</p>
          </details>
        </>
      )}
      {discovering ? <AnalysisState kind="loading" progress detail="Querying passive discovery providers. This can take a moment.">
        Subfinder discovery in progress…
      </AnalysisState> : !localMode && discoveryPage.loading && <AnalysisState kind="loading">Loading discovery results…</AnalysisState>}
      {!localMode && discoveryPage.error && <ErrorNotice message={discoveryPage.error} />}

      <div className="subdomain-controls discovery-filters" style={{ flexWrap: 'wrap' }}>
        <input className="subdomain-search" aria-label="Filter hostnames" maxLength={253}
          placeholder={localMode ? 'Search collected names, labels, IPs…' : 'Search discovered hostnames…'}
          value={search} disabled={disabled && !bulkRunning}
          onChange={e => { setSearch(e.target.value); setPage(1) }} />
        <select aria-label="Filter inventory" value={filter} disabled={disabled && !bulkRunning}
          onChange={e => { setFilter(e.target.value); setPage(1) }}>
          <optgroup label="Discovery snapshot">
            <option value="all">All discovered hostnames</option>
            <option value="interesting">Interesting names</option>
          </optgroup>
          <optgroup label="Collected DNS / CNAME evidence">
            <option value="collected">Collected / manual hosts</option>
            <option value="resolved">Resolved</option>
            <option value="edge">CDN / edge references</option>
            <option value="waf">WAF service references</option>
            <option value="dangling">Potential dangling CNAME</option>
            <option value="unchecked">Collected — missing DNS or CNAME</option>
          </optgroup>
        </select>
        <select aria-label="Discovery provider" value={provider} disabled={disabled && !bulkRunning}
          onChange={e => { setProvider(e.target.value); setPage(1) }}>
          <option value="">All providers</option>
          {provider && !Object.hasOwn(report?.source_counts || {}, provider) && <option value={provider}>{provider}</option>}
          {Object.keys(report?.source_counts || {}).sort().map(source => (
            <option value={source} key={source}>{source}</option>
          ))}
        </select>
        <label className="discovery-dynamic-filter">
          <input type="checkbox" checked={hideDynamic} disabled={disabled && !bulkRunning}
            onChange={e => { setHideDynamic(e.target.checked); setPage(1) }} />
          Hide dynamic hostnames
        </label>
      </div>
      <div className="subdomain-controls" style={{ flexWrap: 'wrap' }}>
        <button type="button" className="verify-button"
          disabled={disabled || loadingPage || !matchingCount}
          onClick={verifyAllDNS}>
          {bulkRunning ? 'Verifying DNS…' : localMode || search || provider || hideDynamic || filter !== 'all'
            ? 'Verify matching DNS' : 'Verify all DNS'}
        </button>
        <button type="button" className="verify-button"
          disabled={disabled || loadingPage || !visible.length}
          onClick={() => analyze(visible.map(row => row.hostname))}>
          {busy === 'page' ? 'Verifying…' : 'Verify page DNS'}
        </button>
        <button type="button" className="verify-button" onClick={wildcard.check}
          disabled={disabled}>
          {wildcard.loading ? 'Checking wildcard…' : 'Check wildcard DNS'}
        </button>
      </div>

      {(localMode || remote) && (
        <p className="data-source">
          {matchingCount.toLocaleString()} matching {localMode ? 'collected' : 'discovered'} hostnames
          {' · '}{checked.length.toLocaleString()} with collected DNS results in this scope.
          {localMode && ' DNS, CNAME and CDN filters use collected evidence only.'}
        </p>
      )}
      {bulkProgress && (
        <div style={{ margin: '12px 0 20px' }}>
          <div className="subdomain-controls" style={{ justifyContent: 'space-between' }}>
            <span role="status">
              {bulkProgress.status === 'preparing' ? 'Loading matching hostnames'
                : bulkProgress.status === 'running' ? 'Verifying DNS'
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
              : 'Collected results are retained. Bulk verification retries only unchecked or incomplete matching hostnames.'}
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
        <AnalysisState kind="loading">Checking DNS responses for synthetic names…</AnalysisState>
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
        {busy === 'batch-cname' ? 'Inspecting CNAME records for visible hostnames…' : busy === 'page' ? 'Verifying visible DNS records…' : busy === 'export' ? 'Preparing complete inventory export…' : 'Analyzing ' + busy + '…'}
      </p>}

      <div className="dns-verification-summary">
        <div className="info-card"><span>DNS checked</span><strong>{checked.length}</strong></div>
        <div className="info-card"><span>Resolved</span><strong>{resolvedCount}</strong></div>
        <div className="info-card"><span>Potential dangling CNAMEs</span><strong>{danglingCount}</strong></div>
      </div>
      <p className="data-source">
        {cnameCount} collected CNAME checks ·{' '}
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
                    {hostEvidence(row) === 'ct-only' && <span className="dns-status-badge dns-unverified">{EVIDENCE_LABELS['ct-only']}</span>}
                    {marked.includes(row.hostname) && <span className="dns-status-badge dns-resolved">★ Marked</span>}
                    {row.dynamic && <span className="dns-status-badge dns-unverified">Dynamic name</span>}
                    <div className="data-source discovery-row-sources">
                      {row.providers.length ? row.providers.join(' · ') : row.source}
                    </div>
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
                    <div className="discovery-row-actions">
                      <button className="subdomain-cname-action" type="button"
                        disabled={disabled} onClick={() => analyze([row.hostname], true)}
                        aria-label={`Analyze ${row.hostname}`}>
                        {busy === row.hostname ? 'Checking…' : row.cname ? 'Recheck' : 'Analyze'}
                      </button>
                      {onMark && <button type="button" className="research-mark" aria-pressed={marked.includes(row.hostname)} aria-label={(marked.includes(row.hostname) ? 'Unmark ' : 'Mark ') + row.hostname} onClick={() => onMark(row.hostname)}>{marked.includes(row.hostname) ? '★' : '☆'}</button>}
                      <OpenAnalysisLink hostname={row.hostname} />
                    </div>
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
      {(localMode || remote) && !matchingCount && <AnalysisState>No matching hostnames found.</AnalysisState>}

      {matchingCount > 0 && (

        <div className="pagination">
          <button
            type="button"
            className="pagination-arrow pagination-prev"
            aria-label="Previous page"
            title="Previous page"
            disabled={batch?.running || currentPage === 1}
            onClick={() => setPage(currentPage - 1)}
          />

          <div className="pagination-counter">
            <input
              key={currentPage}
              className="page-input"
              type="text"
              inputMode="numeric"
              aria-label="Go to page"
              disabled={batch?.running}
              defaultValue={currentPage}
              onFocus={(e) => e.target.select()}
              onBlur={(e) => {
                if (batch?.running) return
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
            disabled={batch?.running || currentPage === totalPages}
            onClick={() => setPage(currentPage + 1)}
          />
        </div>
      )}

      <div className="sitecheck-export sitecheck-export-controls">
        <button type="button" className="sitecheck-export-button sitecheck-export-json"
          disabled={disabled || (!report && !collected.length)} onClick={() => exportInventory('json')}>Export JSON</button>
        <button type="button" className="sitecheck-export-button sitecheck-export-csv"
          disabled={disabled || (!report && !collected.length)} onClick={() => exportInventory('csv')}>Export CSV</button>
      </div>
      <p className="data-source">Export loads the entire retained snapshot and collected evidence across pages and filters on demand.</p>

      <p className="data-source">
        Name labels are heuristics, not evidence of exposed services. CNAME findings are DNS-only:
        a dangling target does not establish exploitability. Delivery indicators use observed DNS aliases.
        They do not prove active CDN or WAF protection. No HTTP requests are made by this check.
      </p>
    </div>
  )
}

export default Subdomains
