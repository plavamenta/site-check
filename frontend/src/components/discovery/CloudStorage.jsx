import { useCheckAll, useCheckAllStep } from '../../hooks/useCheckAll'
import { useAnalysisCheck } from '../../hooks/useAnalysisStatus'
import AnalysisState from '../shared/AnalysisState'
import APIOutcomeNotice from '../shared/APIOutcomeNotice'
import { useEffect, useId, useRef, useState } from 'react'
import { useReportHydration } from '../../hooks/useReportTransfer'
import { apiRequest } from '../../api/client'
import ErrorNotice from '../shared/ErrorNotice'
import { useNetworkInventory } from '../../hooks/useNetworkInventory'
import { buildStorageInventory } from '../../utils/storageInventory'

const STATUS_LABELS = {
  found: 'Storage reference found',
  no_reference: 'No storage reference found',
  not_found: 'Hostname not found',
  incomplete: 'Lookup incomplete'
}

const METHODS = {
  dns: {
    label: 'DNS Discovery',
    description: 'Identify storage references through DNS CNAME records.',
    button: 'Check hostname',
    pending: 'Checking DNS CNAME records...'
  },
  content: {
    label: 'Content Discovery (Crawlee)',
    description: 'Inspect the public HTTPS homepage for cloud storage references in HTML.',
    button: 'Analyze page',
    pending: 'Analyzing page with Crawlee...'
  }
}

export default function CloudStorage({ domain }) {
  const { discovery, manualHostnames, verification, cnameReports } = useNetworkInventory()
  const inventory = buildStorageInventory(domain, discovery, manualHostnames, verification, cnameReports)
  const [inventoryPage, setInventoryPage] = useState(1)
  const pageSize = 15
  const totalPages = Math.max(1, Math.ceil(inventory.references.length / pageSize))
  const page = Math.min(inventoryPage, totalPages)
  const visible = inventory.references.slice((page - 1) * pageSize, page * pageSize)
  const [hostname, setHostname] = useState(domain)
  const [method, setMethod] = useState('dns')
  const [reports, setReports] = useState({})
  const [errors, setErrors] = useState({})
  const [activeMode, setActiveMode] = useState(null)
  const loading = activeMode !== null
  const batch = useCheckAll()
  const requestRef = useRef(null)
  const methodId = useId()

  const baseImport = '/api/cloud-storage/' + encodeURIComponent(domain)
  useReportHydration([baseImport, baseImport + '/content'], ([dns, content]) => {
    setHostname(domain)
    setReports(previous => ({ ...previous, ...(Array.isArray(dns?.references) ? {dns} : {}),
      ...(Array.isArray(content?.references) ? {content} : {}) }))
    setErrors({})
  }, loading)
  const report = reports[method]
  const error = errors[method]
  const selected = METHODS[method]
  useAnalysisCheck('discovery', 'storage-dns', reports.dns, { loading: activeMode === 'dns', error: errors.dns })
  useAnalysisCheck('discovery', 'storage-content', reports.content, { loading: activeMode === 'content', error: errors.content })

  useEffect(() => {
    return () => requestRef.current?.abort()
  }, [])

  useCheckAllStep('storage-dns', () => runStorageCheck('dns'), { busy: loading })
  useCheckAllStep('storage-content', () => runStorageCheck('content'), { busy: loading })

  function checkHostname(event) {
    event.preventDefault()
    return runStorageCheck(method)
  }

  async function runStorageCheck(mode) {
    if (requestRef.current) return

    const target = hostname.trim().toLowerCase().replace(/\.$/, '')
    const scope = domain.toLowerCase().replace(/\.$/, '')

    setReports(previous => ({ ...previous, [mode]: null }))
    setErrors(previous => ({ ...previous, [mode]: null }))

    if (!target || (target !== scope && !target.endsWith('.' + scope))) {
      setErrors(previous => ({
        ...previous,
        [mode]: 'Enter the target domain or one of its subdomains.'
      }))
      return
    }

    const controller = new AbortController()
    requestRef.current = controller
    setActiveMode(mode)

    try {
      const base = `/api/cloud-storage/${encodeURIComponent(domain)}`
      const path = mode === 'content' ? base + '/content' : base
      const query = new URLSearchParams({ hostname: target })

      const data = await apiRequest(
        `${path}?${query}`,
        {
          signal: controller.signal,
          keepReport: true, errorMessage: 'Cloud storage discovery failed'
        }
      )

      if (
        !data ||
        data.hostname !== target ||
        !Object.hasOwn(STATUS_LABELS, data.status) ||
        !Array.isArray(data.references) ||
        (mode === 'dns' && !Array.isArray(data.cname_chain)) ||
        (data.status === 'found' && !data.references.length)
      ) {
        throw new Error('Backend returned an unexpected discovery result.')
      }

      if (!controller.signal.aborted) {
        setReports(previous => ({ ...previous, [mode]: data }))
      }
    } catch (err) {
      if (!controller.signal.aborted) {
        setErrors(previous => ({
          ...previous,
          [mode]: err.message || 'Cloud storage discovery failed.'
        }))
      }
    } finally {
      if (requestRef.current === controller) {
        requestRef.current = null
        if (!controller.signal.aborted) {
          setActiveMode(null)
        }
      }
    }
  }

  return (
    <div className="cloud-storage-content">
      <h3>Discovered subdomains</h3>
      <p className="panel-description">
        Storage references from existing DNS verification. Run DNS verification in
        Discovered Subdomains to populate this table. No additional lookups are required.
      </p>
      <p className="data-source" role="status">
        {inventory.checked} hostnames with collected DNS evidence · {inventory.discovered} discovered · {inventory.incomplete} partial or failed · {inventory.references.length} references
      </p>
      {visible.length ? (
        <>
          <div className="dns-table-wrapper">
            <table className="subdomain-table">
              <thead><tr>
                <th>Discovered hostname</th><th>Provider</th><th>Storage resource</th>
                <th>Endpoint</th><th>Region</th><th>DNS status</th>
              </tr></thead>
              <tbody>
                {visible.map(item => (
                  <tr key={JSON.stringify([item.discovered_hostname, item.hostname, item.endpoint, item.bucket])}>
                    <td className="subdomain-name">{item.discovered_hostname}</td>
                    <td>{item.provider}</td>
                    <td>{item.bucket || (item.account ? 'Account: ' + item.account : 'Not identified')}</td>
                    <td className="subdomain-name">{item.endpoint}</td>
                    <td>{item.region || 'Not identified'}</td>
                    <td>{item.dns_status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {totalPages > 1 && (
            <div className="pagination">
              <button type="button" className="pagination-arrow pagination-prev" aria-label="Previous storage page" disabled={page === 1}
                onClick={() => setInventoryPage(page - 1)} />
              <span className="pagination-counter">{page} / {totalPages}</span>
              <button type="button" className="pagination-arrow pagination-next" aria-label="Next storage page" disabled={page === totalPages}
                onClick={() => setInventoryPage(page + 1)} />
            </div>
          )}
        </>
      ) : (
        <p className="pending">{inventory.checked
          ? 'No storage references in collected address responses.'
          : 'No DNS verification results with storage evidence yet.'}</p>
      )}
      <h3>Individual hostname lookup</h3>
      <div className="section-heading">
        <label htmlFor={methodId}>Discovery method</label>
        <select
          id={methodId}
          className="dns-resolver-select"
          value={method}
          disabled={loading || batch?.running}
          onChange={event => setMethod(event.target.value)}
        >
          {Object.entries(METHODS).map(([key, item]) => (
            <option key={key} value={key}>{item.label}</option>
          ))}
        </select>
      </div>

      <p className="panel-description">
        {selected.description}
        {' '}Enter the domain or a known subdomain.
      </p>

      <form className="subdomain-controls" onSubmit={checkHostname}>
        <input
          type="text"
          className="subdomain-search"
          aria-label="Hostname to check for cloud storage"
          placeholder="assets.example.com"
          value={hostname}
          onChange={event => {
            setHostname(event.target.value)
            setReports({})
            setErrors({})
          }}
          autoComplete="off"
          spellCheck={false}
          required
          maxLength={254}
          disabled={loading || batch?.running}
        />

        <button
          type="submit"
          className="verify-button"
          disabled={loading || batch?.running || !hostname.trim()}
        >
          {loading ? 'Checking...' : selected.button}
        </button>
      </form>

      {error && <ErrorNotice message={error} />}

      {loading && (
        <AnalysisState kind="loading">{METHODS[activeMode].pending}</AnalysisState>
      )}

      <APIOutcomeNotice report={report} />
      {report && (
        <>
          <p className="data-source">
            Checked hostname: {report.hostname}
            {report.http_status != null && (
              <> · HTTP {report.http_status}</>
            )}
          </p>

          <p role="status">
            <span className={
              'dns-status-badge ' +
              (report.status === 'incomplete' ? 'dns-unknown' : 'dns-unverified')
            }>
              {STATUS_LABELS[report.status]}
            </span>
          </p>

          {report.error && <ErrorNotice message={report.error} />}
          {report.note && <p className="pending">{report.note}</p>}

          {report.truncated && !report.note && (
            <p className="pending">Discovery results are limited.</p>
          )}

          {report.references.length > 0 && (
            <>
              <p className="data-source">
                {report.references.length} storage reference(s)
              </p>
              <div className="dns-table-wrapper">
                <table className="subdomain-table">
                  <thead>
                    <tr>
                      <th>Provider</th>
                      <th>Storage resource</th>
                      <th>Endpoint</th>
                      <th>Region</th>
                      <th>Evidence</th>
                      <th>Public access</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.references.map(item => (
                      <tr key={JSON.stringify([
                        item.provider, item.bucket, item.endpoint
                      ])}>
                        <td>{item.provider}</td>
                        <td>{item.bucket || (item.account ? 'Account: ' + item.account : 'Not identified')}</td>
                        <td className="subdomain-name">{item.endpoint}</td>
                        <td>{item.region || 'Not identified'}</td>
                        <td>{item.evidence || item.source || '—'}</td>
                        <td>
                          <span className="dns-status-badge dns-unverified">
                            Not verified
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}

          {method === 'dns' && report.cname_chain?.length > 0 && (
            <details>
              <summary>DNS CNAME chain</summary>
              <div className="dns-table-wrapper">
                <table className="subdomain-table">
                  <thead>
                    <tr>
                      <th>Hostname</th>
                      <th>CNAME target</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.cname_chain.map(hop => (
                      <tr key={hop.hostname}>
                        <td>{hop.hostname}</td>
                        <td>{hop.target}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </details>
          )}

          <p className="data-source">
            Source: {report.source}
            {report.resolver && <> · Resolver: {report.resolver}</>}
          </p>
        </>
      )}

      <p className="data-source">
        References do not confirm bucket ownership, existence or public
        permissions. No bucket contents or access permissions are checked.
        A missing reference does not rule out cloud storage usage.
      </p>
    </div>
  )
}
