import ErrorNotice from '../shared/ErrorNotice'
import { useNetworkInventory } from '../../hooks/useNetworkInventory'
import { useState, useEffect } from 'react'
import { apiRequest } from '../../api/client'
import {
  useWildcardDNS,
  matchesWildcard,
  WILDCARD_STATUSES
} from '../../hooks/useWildcardDNS'

function Subdomains({
  domain,
  onInspectCNAME,
  inspectDisabled = false
}) {

  const [result, setResult] = useState(null)
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(1)

  const { verification, setVerification } = useNetworkInventory()

  const [verifying, setVerifying] = useState(false)
  const [verifyError, setVerifyError] = useState(null)

  const wildcard = useWildcardDNS(domain)

  const pageSize = 15

  useEffect(() => {
  const controller = new AbortController()

  async function fetchSubdomains() {
    try {
      const data = await apiRequest(
        `/api/subdomains/${encodeURIComponent(domain)}`,
        {
          signal: controller.signal,
          errorMessage: 'Subdomain lookup failed'
        }
      )

      if (!controller.signal.aborted) {
        setResult(data)
      }
    } catch (err) {
      if (err.name !== 'AbortError' && !controller.signal.aborted) {
        setResult({
          subdomains: [],
          error: err.message
        })
      }
    }
  }

  fetchSubdomains()

  return () => controller.abort()
}, [domain])

  const loading = !result

  const subdomains = result?.subdomains || []

  const filtered = subdomains.filter((name) =>
    name.toLowerCase().includes(
      search.toLowerCase().trim()
    )
  )

  const totalPages = Math.max(
    1,
    Math.ceil(filtered.length / pageSize)
  )

  const currentPage = Math.min(page, totalPages)

  const visibleSubdomains = filtered.slice(
    (currentPage - 1) * pageSize,
    currentPage * pageSize
  )

  // DNS verification

  async function handleVerify() {
  if (verifying || !visibleSubdomains.length) {
    return
  }

  setVerifying(true)
  setVerifyError(null)

  try {
    const data = await apiRequest(
      `/api/subdomains/${encodeURIComponent(domain)}/verify`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          hostnames: visibleSubdomains
        }),
        errorMessage: 'DNS verification failed'
      }
    )

    const updates = {}

    for (const item of data.results) {
      updates[item.domain] = item
    }

    setVerification(previous => ({
      ...previous,
      ...updates
    }))
  } catch (err) {
    setVerifyError(err.message)
  } finally {
    setVerifying(false)
  }
}

  function getStatusClass(status) {

    switch (status) {

      case 'Resolved':
        return 'dns-resolved'

      case 'NXDOMAIN':
        return 'dns-nxdomain'

      case 'Timeout':
      case 'Unknown':
        return 'dns-unknown'

      default:
        return 'dns-unverified'

    }

  }

  const checked = Object.values(verification)

  const resolvedCount = checked.filter(
    (item) => item.status === 'Resolved'
  ).length

  const nxdomainCount = checked.filter(
    (item) => item.status === 'NXDOMAIN'
  ).length

  const otherCount =
    checked.length - resolvedCount - nxdomainCount

  return (
    <div className="subdomain-content">

      <div className="section-heading">

        {!loading && !result?.error && (
          <span className="status-count">
            {result?.total_found || 0} found
          </span>
        )}

      </div>

      <p className="panel-description">
        Hostnames discovered through multiple
        passive intelligence sources.
      </p>

      {loading && (
        <p className="pending">
          Discovering subdomains using Subfinder...
        </p>
      )}

      {result?.error && (
        <ErrorNotice message={result.error} />
      )}

      {result?.truncated && (
        <p className="pending">
          Discovery results are limited.
        </p>
      )}

      {!loading && !result?.error && (

        <>

          <div className="subdomain-controls">

            <input
              className="subdomain-search"
              type="text"
              placeholder="Filter subdomains..."
              aria-label="Filter subdomains"
              disabled={verifying}
              value={search}
              onChange={(e) => {
                setSearch(e.target.value)
                setPage(1)
              }}
            />

            <button
              className="verify-button"
              onClick={handleVerify}
              disabled={
                verifying || wildcard.loading ||
                visibleSubdomains.length === 0
              }
            >
              {verifying
                ? 'Verifying...'
                : 'Verify DNS'}
            </button>

            <button
              type="button"
              className="verify-button"
              onClick={wildcard.check}
              disabled={wildcard.loading || verifying}
            >
              {wildcard.loading ? 'Checking wildcard…' : 'Check wildcard DNS'}
            </button>

          </div>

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

          {verifyError && (
            <ErrorNotice message={verifyError} />
          )}

          {verifying && (
            <p className="pending">
              Verifying DNS records for
              the current page...
            </p>
          )}

          {checked.length > 0 && (

            <div className="dns-verification-summary">

              <div className="info-card">
                <span>Resolved</span>
                <strong className="resolved-text">
                  {resolvedCount}
                </strong>
              </div>

              <div className="info-card">
                <span>NXDOMAIN</span>
                <strong className="nxdomain-text">
                  {nxdomainCount}
                </strong>
              </div>

              <div className="info-card">
                <span>Other Results</span>
                <strong>
                  {otherCount}
                </strong>
              </div>

            </div>

          )}

          <div className="dns-table-wrapper">

            <table className="subdomain-table">

              <thead>
                <tr>
                  <th>#</th>
                  <th>Subdomain</th>
                  <th>DNS Status</th>
                  <th>IPv4 Addresses</th>
                  <th>IPv6 Addresses</th>
                  <th>Source</th>
                  {onInspectCNAME && <th>CNAME</th>}
                </tr>
              </thead>

              <tbody>

                {visibleSubdomains.map((name, index) => {

                  const info = verification[name]

                  const status = info?.status
                    || 'Unverified'

                  return (

                    <tr key={name}>

                      <td>
                        {(currentPage - 1) * pageSize
                          + index + 1}
                      </td>

                      <td className="subdomain-name">
                        {name}
                      </td>

                      <td>

                        <span
                          className={`dns-status-badge ${
                            getStatusClass(status)
                          }`}
                        >
                          {status}
                        </span>

                        {matchesWildcard(name, info, wildcard.report) && (
                          <div>
                            <span
                              className="dns-status-badge dns-unknown"
                              title="Same address sets as synthetic DNS names; not proof of a wildcard"
                            >
                              Wildcard match
                            </span>
                          </div>
                        )}

                        {info?.errors &&
                          Object.entries(info.errors).map(
                            ([type, message]) => (
                              <small
                                className="dns-record-error"
                                key={type}
                              >
                                {type}: {message}
                              </small>
                            )
                          )}

                      </td>

                      <td className="subdomain-ip">
                        {info?.ipv4?.join('\n') || '—'}
                      </td>

                      <td className="subdomain-ip">
                        {info?.ipv6?.join('\n') || '—'}
                      </td>

                      <td>
                        Subfinder
                      </td>

                      {onInspectCNAME && (
                        <td>
                          <button
                            type="button"
                            className="subdomain-cname-action"
                            disabled={inspectDisabled}
                            aria-label={`Inspect CNAME for ${name}`}
                            onClick={() => onInspectCNAME(name)}
                          >
                            Inspect CNAME
                          </button>
                        </td>
                      )}

                    </tr>

                  )

                })}

              </tbody>

            </table>

          </div>

          {filtered.length === 0 && (
            <p className="pending">
              No matching subdomains found.
            </p>
          )}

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

          <p className="pending">
            {checked.length} of {subdomains.length}
            {' '}displayable subdomains verified.
          </p>

        </>

      )}

      <p className="data-source">
        Discovery: ProjectDiscovery Subfinder.
        Verification: Public DNS resolvers.
        Discovered names may no longer be active
      </p>

    </div>
  )
}

export default Subdomains
