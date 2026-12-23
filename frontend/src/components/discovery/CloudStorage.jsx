import { useEffect, useId, useRef, useState } from 'react'
import { apiRequest } from '../../api/client'
import ErrorNotice from '../shared/ErrorNotice'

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
  const [hostname, setHostname] = useState(domain)
  const [method, setMethod] = useState('dns')
  const [reports, setReports] = useState({})
  const [errors, setErrors] = useState({})
  const [loading, setLoading] = useState(false)
  const requestRef = useRef(null)
  const methodId = useId()

  const report = reports[method]
  const error = errors[method]
  const selected = METHODS[method]

  useEffect(() => {
    return () => requestRef.current?.abort()
  }, [])

  async function checkHostname(event) {
    event.preventDefault()

    if (requestRef.current) return

    const target = hostname.trim().toLowerCase().replace(/\.$/, '')
    const scope = domain.toLowerCase().replace(/\.$/, '')
    const mode = method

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
    setLoading(true)

    try {
      const base = `/api/cloud-storage/${encodeURIComponent(domain)}`
      const path = mode === 'content' ? base + '/content' : base
      const query = new URLSearchParams({ hostname: target })

      const data = await apiRequest(
        `${path}?${query}`,
        {
          signal: controller.signal,
          errorMessage: 'Cloud storage discovery failed'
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
          setLoading(false)
        }
      }
    }
  }

  return (
    <div className="cloud-storage-content">
      <div className="section-heading">
        <label htmlFor={methodId}>Discovery method</label>
        <select
          id={methodId}
          className="dns-resolver-select"
          value={method}
          disabled={loading}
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
          disabled={loading}
        />

        <button
          type="submit"
          className="verify-button"
          disabled={loading || !hostname.trim()}
        >
          {loading ? 'Checking...' : selected.button}
        </button>
      </form>

      {error && <ErrorNotice message={error} />}

      {loading && (
        <p className="pending" role="status">{selected.pending}</p>
      )}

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
                      <th>Bucket candidate</th>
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
                        <td>{item.bucket || 'Not identified'}</td>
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
