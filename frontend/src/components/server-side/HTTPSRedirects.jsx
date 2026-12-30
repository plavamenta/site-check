import { useState } from 'react'

function HTTPSRedirects({ report, loading }) {

  const [active, setActive] = useState('http')

  const selected = report?.[active]
  const otherHostnameChange =
    report?.other_hostname_change ?? report?.hostname_change

  // ==================== DISPLAY HELPERS ====================

  function displayBoolean(value, inverse = false) {

    if (value == null) {

      return (
        <span className="web-unknown">
          Unknown
        </span>
      )
    }

    const positive = inverse ? !value : value

    return (
      <span className={
        positive ? 'web-present' : 'web-review'
      }>
        {value ? 'Yes' : 'No'}
      </span>
    )
  }

  function statusClass(status) {

    if (status >= 200 && status < 300) {
      return 'web-present'
    }

    if (status >= 300 && status < 400) {
      return 'web-review'
    }

    if (status >= 400) {
      return 'web-missing'
    }

    return 'web-unknown'
  }

  // ==================== OVERVIEW FIELDS ====================

  const fields = [
    {
      label: 'HTTP Available',
      value: displayBoolean(report?.http_available)
    },
    {
      label: 'HTTPS Available',
      value: displayBoolean(report?.https_available)
    },
    {
      label: 'HTTP to HTTPS',
      value: report?.http_to_https !== true &&
        report?.http?.https_upgrade === true
        ? <span className="web-review">Redirect observed</span>
        : displayBoolean(report?.http_to_https)
    },
    {
      label: 'HTTPS Downgrade Observed',
      value: displayBoolean(
        report?.https_downgrade,
        true
      )
    },
    {
      label: 'WWW Redirect',
      value: (
        <span className="web-unknown">
          {report?.www_hostname_change === true
            ? 'Yes'
            : report?.www_hostname_change === false
              ? 'No'
              : 'Unknown'}
        </span>
      )
    },
    {
      label: 'Other Hostname Change',
      value: displayBoolean(otherHostnameChange, true)
    },
    {
      label: 'Redirect Loop Detected',
      value: displayBoolean(
        report?.redirect_loop,
        true
      )
    },
    {
      label: 'Blocked Destination',
      value: report?.blocked_destination === true
        ? <span className="web-missing">Yes</span>
        : displayBoolean(
            report?.blocked_destination,
            true
          )
    }
  ]

  // ==================== HTTPS AND REDIRECTS PANEL ====================

  return (

    <section className="panel web-redirect-panel">

      <h3>HTTPS &amp; Server-Side Redirects</h3>

      <p className="panel-description">
        Analyze HTTPS availability, HTTP-to-HTTPS
        redirection and server-side redirect chains.
      </p>

      {!report && (

        <p className="pending">
          {loading
            ? 'Analyzing redirects…'
            : 'Run a web security check to view results.'}
        </p>

      )}

      {report && (

        <>

          {/* REDIRECT OVERVIEW */}

          <div className="info-grid">

            {fields.map(field => (

              <div
                className="info-card"
                key={field.label}
              >
                <span>{field.label}</span>
                <strong>{field.value}</strong>
              </div>

            ))}

          </div>

          {/* REDIRECT CHAIN */}

          <h4>Server-Side Redirect Chain</h4>

          <div className="redirect-tabs">

            {['http', 'https'].map(protocol => (

              <button
                key={protocol}
                type="button"
                className={
                  active === protocol
                    ? 'redirect-active'
                    : ''
                }
                aria-pressed={active === protocol}
                onClick={() => setActive(protocol)}
              >

                {protocol.toUpperCase()} Entry

              </button>

            ))}

          </div>

          {selected && (

            <>

              {/* CHAIN SUMMARY */}

              <div className="info-grid">

                <div className="info-card">
                  <span>Redirect Followed</span>
                  <strong>
                    {selected.redirect_count} / {selected.max_redirects ?? 10}
                  </strong>
                </div>

                <div className="info-card">
                  <span>Final Status</span>
                  <strong>
                    {selected.final_status ?? '—'}
                  </strong>
                </div>

                <div className="info-card">
                  <span>Chain Completed</span>
                  <strong>
                    {displayBoolean(selected.completed)}
                  </strong>
                </div>

              </div>

              {/* CONNECTION HOPS */}

              <div className="redirect-chain">

                {selected.chain.length === 0 && (

                  <p className="pending">
                    No HTTP response received
                    for this entry point.
                  </p>

                )}

                {selected.chain.map((hop, index) => (

                  <div key={index}>

                    <div className="redirect-hop">

                      <span className={
                        `web-status ${statusClass(hop.status)}`
                      }>
                        {hop.status}
                      </span>

                      <div className="redirect-hop-info">

                        <strong>{hop.url}</strong>

                        <span>
                          Connected IP: {hop.connected_ip}
                          {' · '}
                          Port: {hop.port ?? '—'}
                        </span>

                      </div>

                      {index === selected.chain.length - 1 &&
                        selected.completed && (

                          <span className="web-present">
                            Final
                          </span>

                        )}

                    </div>

                    {index < selected.chain.length - 1 && (

                      <div className="redirect-arrow">
                        ↓
                      </div>

                    )}

                  </div>

                ))}

                {/* BLOCKED DESTINATION */}

                {selected.blocked && (

                  <>

                    {selected.chain.length > 0 && (

                      <div className="redirect-arrow">
                        ↓
                      </div>

                    )}

                    <div className="redirect-hop redirect-blocked-hop">

                      <span className="web-status web-missing">
                        Blocked
                      </span>

                      <div className="redirect-hop-info">

                        <strong>
                          {selected.blocked_destination ||
                            'Unknown destination'}
                        </strong>

                        {selected.blocked_ip && (

                          <span>
                            Blocked IP: {selected.blocked_ip}
                          </span>

                        )}

                        <span>
                          {selected.error ||
                            'Connection prevented'}
                        </span>

                      </div>

                    </div>

                  </>

                )}

                {/* REDIRECT LOOP */}

                {selected.redirect_loop && (

                  <>

                    <div className="redirect-arrow">
                      ↓
                    </div>

                    <div className="redirect-hop redirect-blocked-hop">

                      <span className="web-status web-missing">
                        Loop
                      </span>

                      <div className="redirect-hop-info">

                        <strong>
                          {selected.chain.at(-1)?.redirect_to ||
                            'Previously visited destination'}
                        </strong>

                        <span>
                          Redirect loop detected.
                          Analysis stopped.
                        </span>

                      </div>

                    </div>

                  </>

                )}

              </div>

              {/* CONNECTION ERRORS */}

              {selected.error &&
                !selected.blocked &&
                !selected.redirect_loop && (

                  <p className="web-review">
                    {selected.error}
                  </p>

                )}

              {/* OBSERVED DESTINATION */}

              {!selected.completed &&
                !selected.blocked &&
                !selected.redirect_loop &&
                selected.chain.at(-1)?.redirect_to && (

                  <p className="redirect-destination">
                    Observed destination:
                    {' '}
                    {selected.chain.at(-1).redirect_to}
                  </p>

                )}

              {/* FINAL DESTINATION */}

              {selected.final_url && (

                <p className="redirect-destination">
                  Final destination:
                  {' '}
                  {selected.final_url}
                </p>

              )}

              {/* REDIRECT FINDINGS */}

              <div className="redirect-findings">

                <h4>Redirect Findings</h4>

                {selected.findings == null ? (

                  <p className="pending">
                    Refresh the report to retrieve
                    detailed redirect findings.
                  </p>

                ) : selected.findings.length > 0 ? (

                  selected.findings.map((finding, index) => (

                    <div
                      className={
                        `redirect-finding redirect-${finding.severity}`
                      }
                      key={index}
                    >

                      <strong>
                        {finding.type}
                      </strong>

                      {finding.destination && (

                        <p className="redirect-finding-url">
                          {finding.destination}
                        </p>

                      )}

                      {finding.ip && (

                        <p>
                          Blocked IP: {finding.ip}
                        </p>

                      )}

                      {finding.port != null && (

                        <p>
                          Port: {finding.port}
                        </p>

                      )}

                      {finding.message && (

                        <p>
                          {finding.message}
                        </p>

                      )}

                    </div>

                  ))

                ) : (

                  <p className={
                    selected.completed
                      ? 'web-present'
                      : 'pending'
                  }>
                    {selected.completed
                      ? 'No additional redirect findings.'
                      : 'Analysis incomplete. No additional findings observed.'}
                  </p>

                )}

              </div>

            </>

          )}

        </>

      )}

      <p className="data-source">
        Only server-side HTTP redirects (301, 302, 303,
        307, 308) are analyzed. JavaScript redirects
        and HTML meta refresh redirects are not included.
      </p>

      <p className="data-source">
        Public cross-domain redirects, HTTPS downgrades
        and supported web ports are followed.
        Internal destinations, unsupported ports
        and unapproved query parameters are blocked.
        Query values are redacted.
        Maximum: 10 redirects per entry point.
      </p>

    </section>

  )
}

export default HTTPSRedirects