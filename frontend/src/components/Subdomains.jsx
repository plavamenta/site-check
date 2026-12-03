
import { useState, useEffect } from 'react'

function Subdomains({ domain }) {

  const [result, setResult] = useState(null)
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(1)

  const [verification, setVerification] = useState({})
  const [verifying, setVerifying] = useState(false)
  const [verifyError, setVerifyError] = useState(null)

  const pageSize = 15

  useEffect(() => {

    const controller = new AbortController()

    async function fetchSubdomains() {

      try {

        const response = await fetch(
          `/api/subdomains/${encodeURIComponent(domain)}`,
          { signal: controller.signal }
        )

        const data = await response.json()

        if (!response.ok) {
          throw new Error(
            data.detail || 'Subdomain lookup failed'
          )
        }

        setResult(data)

      } catch (err) {

        if (err.name !== 'AbortError') {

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

      const response = await fetch(
        `/api/subdomains/${encodeURIComponent(domain)}/verify`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({
            hostnames: visibleSubdomains
          })
        }
      )

      const data = await response.json()

      if (!response.ok) {

        throw new Error(
          typeof data.detail === 'string'
            ? data.detail
            : 'DNS verification failed'
        )

      }

      const updates = {}

      for (const item of data.results) {
        updates[item.domain] = item
      }

      setVerification((previous) => ({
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
    <section className="panel">

      <div className="section-heading">

        <h3>Discovered Subdomains</h3>

        {!loading && !result?.error && (
          <span className="status-count">
            {result?.total_found || 0} found
          </span>
        )}

      </div>

      <p className="panel-description">
        Hostnames discovered through public
        Certificate Transparency logs.
      </p>

      {loading && (
        <p className="pending">
          Searching Certificate Transparency logs...
        </p>
      )}

      {result?.error && (
        <p className="pending">
          {result.error}
        </p>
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
                verifying ||
                visibleSubdomains.length === 0
              }
            >
              {verifying
                ? 'Verifying...'
                : 'Verify DNS'}
            </button>

          </div>

          {verifyError && (
            <p className="error">
              {verifyError}
            </p>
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
                        CT Logs
                      </td>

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
                disabled={
                  currentPage === 1 || verifying
                }
                onClick={() =>
                  setPage(currentPage - 1)
                }
              >
                Previous
              </button>

              <span>
                Page {currentPage} of {totalPages}
              </span>

              <button
                disabled={
                  currentPage === totalPages ||
                  verifying
                }
                onClick={() =>
                  setPage(currentPage + 1)
                }
              >
                Next
              </button>

            </div>

          )}

          <p className="pending">
            {checked.length} of {subdomains.length}
            {' '}displayable subdomains verified.
          </p>

        </>

      )}

      <p className="data-source">
        Discovery: crt.sh — Certificate Transparency.
        Verification: Public DNS resolvers.
        A resolved hostname does not guarantee
        that a website is accessible.
      </p>

    </section>
  )
}

export default Subdomains
