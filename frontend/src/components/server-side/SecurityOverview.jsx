function SecurityOverview({ result, loading, onOpen }) {

  const headers = result?.summary
  const cookies = result?.cookie_security?.summary
  const redirects = result?.https_redirects
  const otherHostnameChange =
    redirects?.other_hostname_change ?? redirects?.hostname_change
  const wwwHostnameChange = redirects?.www_hostname_change
  const upgradeObserved = redirects?.http?.https_upgrade === true

  // ==================== SUMMARY ROWS ====================

  const rows = [
    {
      name: 'Response Access',
      panel: 'redirects',
      value: result?.access_status ?? '—',
      status: !result?.access_status
        ? 'Unknown'
        : result.status === 'partial'
          ? 'Incomplete'
          : 'Available'
    },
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
      name: 'HTTP to HTTPS',
      panel: 'redirects',
      value: redirects?.http_to_https === true
        ? 'Yes'
        : upgradeObserved
          ? 'Redirect observed'
          : redirects?.http_to_https === false
            ? 'No'
            : '—',
      status: redirects?.http_to_https === true
        ? 'Detected'
        : upgradeObserved
          ? 'Incomplete'
          : redirects?.http_to_https === false
            ? 'Review required'
            : 'Unknown'
    },
    {
      name: 'WWW Redirect',
      panel: 'redirects',
      value: wwwHostnameChange === true
        ? 'Yes'
        : wwwHostnameChange === false
          ? 'No'
          : '—',
      status: wwwHostnameChange === true
        ? 'Informational'
        : wwwHostnameChange === false
          ? 'Not detected'
          : 'Unknown'
    },
    {
      name: 'Other Hostname Change',
      panel: 'redirects',
      value: otherHostnameChange === true
        ? 'Yes'
        : otherHostnameChange === false
          ? 'No'
          : '—',
      status: otherHostnameChange === true
        ? 'Review required'
        : otherHostnameChange === false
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
          otherHostnameChange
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

          {!result.access_status &&
            result.http_status != null &&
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