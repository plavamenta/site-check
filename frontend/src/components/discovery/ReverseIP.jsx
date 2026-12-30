import { useAnalysisError } from '../../hooks/useAnalysisError'
import { useCheckAll, useCheckAllStep } from '../../hooks/useCheckAll'
import { useAnalysisCheck } from '../../hooks/useAnalysisStatus'
import AnalysisState from '../shared/AnalysisState'
import { lastAnalysisTime, reportStatus, reportTime } from '../../utils/analysisStatus'
import { useEffect, useRef, useState } from 'react'
import ErrorNotice from '../shared/ErrorNotice'
import OpenAnalysisLink from '../shared/OpenAnalysisLink'
import { useReportHydration } from '../../hooks/useReportTransfer'
import { apiRequest } from '../../api/client'
import { formatDateOnly } from '../../utils/formatters'
import {
  mergeReversePage, groupReverseVerification, REVERSE_IP_PAGE_SIZE, MAX_PROVIDER_PAGES
} from '../../utils/reverseIP'

const ASSOCIATIONS = {
  match: ['Matches selected IP', 'dns-resolved'],
  different_ip: ['Different IP observed', 'dns-unverified'],
  not_resolved: ['No A/AAAA observed', 'dns-nxdomain'],
  inconclusive: ['Inconclusive', 'dns-unknown'],
}

function ReverseIPResults({ ip, addresses, onSelect }) {
  const [result, setResult] = useState(null)
  const batch = useCheckAll()
  const [verified, setVerified] = useState({})
  const [page, setPage] = useState(1)
  const [busy, setBusy] = useState(null)
  const [error, setError, failure] = useAnalysisError()
  const requestRef = useRef(null)
  useReportHydration(['/api/reverse-ip/' + encodeURIComponent(ip)], ([raw]) => {
    if (!raw) return
    try { setResult(mergeReversePage(null, raw, null, ip)); setPage(1); setVerified({}); setError(null) }
    catch { /* unexpected provider shape is not imported */ }
  }, Boolean(busy))
  useCheckAllStep('reverse', () => lookup(), { busy: Boolean(busy) })
  useAnalysisCheck('discovery', 'reverse', result, {
    loading: Boolean(busy), error, failure, checkedAt: lastAnalysisTime(reportTime(result), Object.values(verified).map(item => item.verified_at)),
    status: !busy && !error && result?.paginationIncomplete && ['observed', 'no_data'].includes(reportStatus(result)) ? 'partial' : undefined,
    detail: result ? result.rows.length + ' records loaded' : null
  })

  useEffect(() => () => requestRef.current?.abort(), [])

  const endpoint = '/api/reverse-ip/' + encodeURIComponent(ip)
  const totalPages = Math.max(1, Math.ceil((result?.rows.length || 0) / REVERSE_IP_PAGE_SIZE))
  const currentPage = Math.min(page, totalPages)
  const visible = (result?.rows || []).slice((currentPage - 1) * REVERSE_IP_PAGE_SIZE,
    currentPage * REVERSE_IP_PAGE_SIZE)
  const pageLimit = result?.cursors.length >= MAX_PROVIDER_PAGES

  async function lookup(more = false) {
    if (requestRef.current || (more && (!result?.nextCursor || pageLimit))) return
    const controller = new AbortController()
    requestRef.current = controller
    setBusy(more ? 'more' : 'lookup')
    setError(null)
    const cursor = more ? result.nextCursor : null
    try {
      const query = cursor === null ? '' : '?' + new URLSearchParams({ cursor })
      const report = await apiRequest(endpoint + query, {
        signal: controller.signal, errorMessage: 'Reverse IP lookup failed'
      })
      const merged = mergeReversePage(more ? result : null, report, cursor, ip)
      if (controller.signal.aborted) return
      setResult(merged)
      if (!more) {
        setPage(1)
        setVerified({})
      }
    } catch (err) {
      if (!controller.signal.aborted) setError(err)
    } finally {
      if (requestRef.current === controller) {
        requestRef.current = null
        if (!controller.signal.aborted) setBusy(null)
      }
    }
  }

  async function verify(rows) {
    if (requestRef.current || !rows.length) return
    const controller = new AbortController()
    requestRef.current = controller
    setBusy('verify')
    setError(null)
    const failures = []
    try {
      for (const group of groupReverseVerification(rows)) {
        if (controller.signal.aborted) break
        try {
          const report = await apiRequest(endpoint + '/verify', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(group), signal: controller.signal,
            keepReport: true, errorMessage: 'Reverse IP DNS verification failed'
          })
          if (report.ip !== ip || !Array.isArray(report.results) ||
              report.results.some(row => !group.hostnames.includes(row.domain) ||
                !Object.hasOwn(ASSOCIATIONS, row.association) ||
                !Array.isArray(row.ipv4) || !Array.isArray(row.ipv6) ||
                !Number.isFinite(Date.parse(row.verified_at)))) {
            throw new Error('Unexpected Reverse IP DNS verification response.')
          }
          if (controller.signal.aborted) break
          setVerified(previous => ({
            ...previous, ...Object.fromEntries(report.results.map(row => [row.domain, row]))
          }))
          if (new Set(report.results.map(row => row.domain)).size !== group.hostnames.length) {
            failures.push('Some DNS verification results were missing.')
          }
        } catch (err) {
          if (!controller.signal.aborted) failures.push(err.message)
        }
      }
      if (!controller.signal.aborted && failures.length) setError([...new Set(failures)].join(' '))
    } finally {
      if (requestRef.current === controller) {
        requestRef.current = null
        if (!controller.signal.aborted) setBusy(null)
      }
    }
  }

  return (
    <>
      <div className="reverse-ip-controls">
        <select aria-label="Select IP address" value={ip} disabled={Boolean(busy) || batch?.running}
          onChange={event => onSelect(event.target.value)}>
          {addresses.map(address => <option key={address} value={address}>{address}</option>)}
        </select>
        <button type="button" className="reverse-ip-lookup" onClick={() => lookup()} disabled={!!busy || batch?.running}>
          {busy === 'lookup' ? 'Looking up…' : result ? 'Lookup again' : 'Lookup'}
        </button>
        {result && (
          <button type="button" className="verify-button" onClick={() => verify(visible)}
            disabled={!!busy || !visible.length}>
            {busy === 'verify' ? 'Verifying DNS…' : 'Verify page DNS'}
          </button>
        )}
      </div>
      {busy && <p className="pending" role="status">
        {busy === 'verify' ? 'Checking current A/AAAA records…' : 'Retrieving VirusTotal results…'}
      </p>}
      {error && <ErrorNotice message={error} />}
      {result && (
        <>
          <div className="section-heading discovery-header">
            <span className="status-count">{result.rows.length} unique domains loaded</span>
            {result.totalRecords !== null && <span className="status-count">
              {result.totalRecords} provider resolution records
            </span>}
          </div>
          <p className="data-source">
            {result.cursors.length} provider {result.cursors.length === 1 ? 'page' : 'pages'} loaded
            {' · '}Last page: {new Date(result.api.checked_at).toLocaleString()}
            {' · '}{result.api.cached ? 'Cached' : 'Live'}
          </p>
          {result.skipped > 0 && <p className="pending">Some resolution records were malformed or incomplete.</p>}
          {result.paginationIncomplete && <p className="pending">
            Provider pagination could not continue. The loaded results are retained.
          </p>}
          {pageLimit && result.nextCursor && <p className="pending">
            The {MAX_PROVIDER_PAGES}-page limit for this lookup was reached. Additional records may exist.
          </p>}
          {visible.length > 0 ? (
            <div className="dns-table-wrapper">
              <table className="ip-table reverse-ip-table">
                <thead><tr>
                  <th>Associated Domain</th><th>Last Observed</th><th>Resolver</th>
                  <th>Current DNS association</th><th>Action</th>
                </tr></thead>
                <tbody>
                  {visible.map(item => {
                    const evidence = verified[item.domain]
                    const [label, tone] = evidence ? ASSOCIATIONS[evidence.association]
                      : ['Not checked', 'dns-unverified']
                    return (
                      <tr key={item.domain}>
                        <td className="ip-address">{item.domain}</td>
                        <td>{formatDateOnly(item.last_seen, { month: 'short' })}</td>
                        <td>{item.resolver || 'Unknown'}</td>
                        <td>
                          <span className={'dns-status-badge ' + tone}>{label}</span>
                          {evidence && <>
                            <div className="subdomain-ip">{[...evidence.ipv4, ...evidence.ipv6].join('\n') || '—'}</div>
                            {Object.entries(evidence.errors || {}).map(([kind, message]) =>
                              <small className="dns-record-error" key={kind}>{kind}: {message}</small>)}
                            <small className="data-source">Checked: {new Date(evidence.verified_at).toLocaleString()}</small>
                          </>}
                        </td>
                        <td>
                          <div className="discovery-row-actions">
                            <button type="button" className="subdomain-cname-action" disabled={!!busy || batch?.running}
                              aria-label={`Verify DNS for ${item.domain}`} onClick={() => verify([item])}>
                              {evidence ? 'Recheck DNS' : 'Verify DNS'}
                            </button>
                            <OpenAnalysisLink hostname={item.domain} />
                          </div>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          ) : <p className="pending">
            {result.nextCursor || result.paginationIncomplete || result.skipped
              ? 'No valid domains on loaded pages.' : 'No associated domains found.'}
          </p>}
          {totalPages > 1 && (
            <div className="pagination">
              <button type="button" className="pagination-arrow pagination-prev"
                aria-label="Previous Reverse IP page" disabled={currentPage === 1 || !!busy}
                onClick={() => setPage(currentPage - 1)} />
              <span className="pagination-counter">{currentPage}/{totalPages}</span>
              <button type="button" className="pagination-arrow pagination-next"
                aria-label="Next Reverse IP page" disabled={currentPage === totalPages || !!busy}
                onClick={() => setPage(currentPage + 1)} />
            </div>
          )}
          {result.nextCursor && !pageLimit && (
            <div className="reverse-ip-controls">
              <button type="button" className="reverse-ip-lookup" disabled={!!busy || batch?.running} onClick={() => lookup(true)}>
                {busy === 'more' ? 'Loading more…' : 'Load more'}
              </button>
              <span className="data-source">Additional provider records may be available.</span>
            </div>
          )}
        </>
      )}
    </>
  )
}

export default function ReverseIP({ addresses = [] }) {
  const [selectedIP, setSelectedIP] = useState('')
  const uniqueAddresses = [...new Set(addresses)]
  const currentIP = uniqueAddresses.includes(selectedIP) ? selectedIP : uniqueAddresses[0] || ''
  useReportHydration(uniqueAddresses.map(ip => '/api/reverse-ip/' + encodeURIComponent(ip)), values => {
    const match = values.find(raw => raw?.ip && uniqueAddresses.includes(raw.ip))
    if (match) setSelectedIP(match.ip)
  })
  useCheckAllStep('reverse', null, { enabled: !currentIP, skipReason: 'No public IP available' })
  return (
    <div className="reverse-ip-content">
      <p className="panel-description">
        Discover current and historical DNS resolutions associated with an IP address.
        Optional DNS verification compares observed A/AAAA records with the selected IP.
        Related domains may be outside the investigation scope and are not added to Infrastructure Mapping.
      </p>
      {currentIP ? (
        <ReverseIPResults key={currentIP} ip={currentIP} addresses={uniqueAddresses} onSelect={setSelectedIP} />
      ) : <AnalysisState>No IP addresses available.</AnalysisState>}
      <p className="data-source">Source: VirusTotal · Passive DNS intelligence; Cloudflare / Google DNS for verification.</p>
    </div>
  )
}
