function SecurityOverview({ result, loading, onOpen }) {

  const headers = result?.summary
  const cookies = result?.cookie_security?.summary
  const redirects = result?.https_redirects

  // ==================== SUMMARY ROWS ====================

  const rows = [
    {
      name: 'HTTP Security Headers',
      panel: 'headers',
      value: headers
        ? `${headers.missing} missing · ${headers.review} require review`
        : '—',
      status: !headers
        ? 'Not available'
        : headers.missing > 0 || headers.review > 0
          ? 'Review required'
          : 'No warnings'
    },
    {
      name: 'Cookie Security',
      panel: 'cookies',
      value: cookies
        ? `${cookies.review} of ${cookies.total} require review`
        : '—',
      status: !cookies
        ? 'Not available'
        : result.cookie_security.unparsed_count > 0
          ? 'Review required'
          : cookies.total === 0
            ? 'No cookies observed'
            : cookies.review > 0
              ? 'Review required'
              : 'No warnings'
    },
    
    {
      name: 'Redirect Loop Detected',
      panel: 'redirects',
      value: redirects?.redirect_loop === true
        ? 'Yes'
        : redirects?.redirect_loop === false
            ? 'No'
            : '—',
      status: redirects?.redirect_loop === true
        ? 'Review required'
        : redirects?.redirect_loop === false
            ? 'Not detected'
            : 'Unknown'
    },
    
    {
      name: 'Hostname Changed',
      panel: 'redirects',
      value: redirects?.hostname_change === true
        ? 'Yes'
        : redirects?.hostname_change === false
            ? 'No'
            : '—',
      status: redirects?.hostname_change === true
        ? 'Review required'
        : redirects?.hostname_change === false
            ? 'Not detected'
            : 'Unknown'
    },

    {
      name: 'Server-Side Redirects',
      panel: 'redirects',
      value: redirects
        ? `HTTP: ${redirects.http?.redirect_count ?? '—'} · HTTPS: ${redirects.https?.redirect_count ?? '—'} redirects`
        : '—',
      status: !redirects
        ? 'Not available'
        : redirects.redirect_loop ||
          redirects.https_downgrade ||
          redirects.blocked_destination ||
          redirects.hostname_change
          ? 'Review required'
          : redirects.http?.completed &&
            redirects.https?.completed
            ? 'Completed'
            : 'Incomplete'
    }
  ]

  // ==================== STATUS DISPLAY ====================

  function statusClass(status) {

    if ([
      'Available',
      'Detected',
      'Completed',
      'No warnings',
      'Not detected'
    ].includes(status)) {
      return 'web-present'
    }

    if ([
      'Review required',
      'Incomplete'
    ].includes(status)) {
      return 'web-review'
    }

    return 'web-unknown'
  }

  // ==================== SECURITY OVERVIEW ====================

  return (

    <div className="web-overview-content">

      <p className="panel-description">
        Centralized summary of the website's observed
        security configuration and findings.
      </p>

      {!result && (

        <p className="pending">
          {loading
            ? 'Analyzing web security…'
            : 'Run a web security check to view results.'}
        </p>

      )}

      {result && (

        <>

          <div className="info-grid">

            <div className="info-card">
              <span>HTTP Status</span>
              <strong>{result.http_status ?? '—'}</strong>
            </div>

            <div className="info-card">
              <span>Connected IP</span>
              <strong>{result.connected_ip ?? '—'}</strong>
            </div>

            <div className="info-card">
              <span>Analyzed URL</span>
              <strong>
                {result.http_status != null
                  ? result.url
                  : '—'}
              </strong>
            </div>

          </div>

          <div className="dns-table-wrapper web-summary-table">

            <table>

              <thead>
                <tr>
                  <th>Analysis</th>
                  <th>Result</th>
                  <th>Status</th>
                </tr>
              </thead>

              <tbody>

                {rows.map(row => (

                  <tr
                    key={row.name}
                    className={`web-summary-${row.panel}`}
                  >

                    <td>
                      <button
                        type="button"
                        className="web-summary-link"
                        onClick={() => onOpen(row.panel)}
                      >
                        {row.name}
                      </button>
                    </td>

                    <td>{row.value}</td>

                    <td>
                      <span className={
                        `web-status ${statusClass(row.status)}`
                      }>
                        {row.status}
                      </span>
                    </td>

                  </tr>

                ))}

              </tbody>

            </table>

          </div>

          {result.analysis_warning && (

            <p className="pending">
              {result.analysis_warning}
            </p>

          )}

          {result.http_status != null &&
            result.http_status >= 400 && (

              <p className="pending">
                The server returned an error response.
                Its headers may differ from the normal page.
              </p>

          )}

          <p className="data-source">

            Checked: {new Date(
              result.checked_at
            ).toLocaleString('en-GB')}

          </p>

          <p className="data-source">
            Results are cached for 20 minutes per target path.
            Findings do not establish confirmed vulnerabilities.
          </p>

        </>

      )}

    </div>

  )
}

export default SecurityOverview