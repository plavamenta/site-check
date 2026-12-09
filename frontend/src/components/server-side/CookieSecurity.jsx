import { useState } from 'react'

function CookieSecurity({ report, loading }) {

  const [expanded, setExpanded] = useState(null)

  const cookies = report?.cookies || []

  const statistics = [
    {
      label: 'Total Cookies',
      value: report?.summary?.total,
      className: 'web-total'
    },
    {
      label: 'Secure',
      value: report?.summary?.secure,
      className: 'web-present'
    },
    {
      label: 'HttpOnly',
      value: report?.summary?.http_only,
      className: 'web-present'
    },
    {
      label: 'Review Required',
      value: report?.summary?.review,
      className: 'web-review'
    }
  ]

  // ==================== DISPLAY HELPERS ====================

  function displayFlag(value) {

    if (value == null) {
      return <span className="web-unknown">—</span>
    }

    return (
      <span className={value ? 'web-present' : 'web-review'}>
        {value ? '✓' : '✗'}
      </span>
    )
  }

  function statusClass(status) {

    if (status === 'Protected attributes') {
      return 'web-present'
    }

    if (status === 'Review required') {
      return 'web-review'
    }

    return 'web-unknown'
  }

  function formatDate(value) {

    if (!value) return '—'

    const date = new Date(value)

    if (Number.isNaN(date.getTime())) {
      return 'Not available'
    }

    return date.toLocaleString('en-GB', {
      timeZone: 'UTC'
    }) + ' UTC'
  }

  // ==================== COOKIE SECURITY PANEL ====================

  return (

    <div className="web-cookie-content">

      <p className="panel-description">
        Only server-issued cookies delivered through Set-Cookie
        response headers are analyzed. Cookies created dynamically
        by JavaScript are not included.
      </p>

      {!report && (

        <p className="pending">
          {loading
            ? 'Analyzing cookies…'
            : 'Run a web security check to view cookies.'}
        </p>

      )}

      {report && (

        <>

          <div className="web-stat-grid">

            {statistics.map(stat => (

              <div
                key={stat.label}
                className={`web-stat ${stat.className}`}
              >
                <span>{stat.label}</span>
                <strong>{stat.value ?? '—'}</strong>
              </div>

            ))}

          </div>

          {report.unparsed_count > 0 && (

            <p className="pending">
              {report.unparsed_count} cookie headers
              could not be parsed.
            </p>

          )}

          {cookies.length === 0 ? (

            <p className="pending">
              No cookies parsed from this HTTP response.
            </p>

          ) : (

            <div className="dns-table-wrapper">

              <table className="cookie-table">

                <thead>
                  <tr>
                    <th>Cookie</th>
                    <th>Secure</th>
                    <th>HttpOnly</th>
                    <th>SameSite</th>
                    <th>Type</th>
                    <th>Status</th>
                    <th>Details</th>
                  </tr>
                </thead>

                <tbody>

                  {cookies.map((cookie, index) => (

                    <CookieRow
                      key={index}
                      cookie={cookie}
                      expanded={expanded === index}
                      onToggle={() =>
                        setExpanded(previous =>
                          previous === index ? null : index
                        )
                      }
                      displayFlag={displayFlag}
                      statusClass={statusClass}
                      formatDate={formatDate}
                    />

                  ))}

                </tbody>

              </table>

            </div>

          )}

        </>

      )}

      <p className="data-source">
        Raw cookie values are not stored in reports or displayed.
        Value formats and cookie purposes are heuristic
        classifications. Findings indicate potential
        configuration weaknesses, not confirmed vulnerabilities.
      </p>

    </div>

  )
}


// ==================== COOKIE DETAILS ====================

function CookieRow({
  cookie,
  expanded,
  onToggle,
  displayFlag,
  statusClass,
  formatDate
}) {

  const details = [
    {
      label: 'Possible Purpose',
      value: cookie.purpose || 'Unknown'
    },
    {
      label: 'Value Length',
      value: cookie.value_analysis?.length != null
        ? `${cookie.value_analysis.length} characters`
        : '—'
    },
    {
      label: 'Value Format',
      value: cookie.value_analysis?.format || '—'
    },
    {
      label: 'Value Empty',
      value: cookie.value_analysis?.empty == null
        ? 'Unknown'
        : cookie.value_analysis.empty ? 'Yes' : 'No'
    },
    {
      label: 'Domain',
      value: cookie.domain
    },
    {
      label: 'Path',
      value: cookie.path
    },
    {
      label: 'Host-only',
      value: cookie.host_only == null
        ? 'Unknown'
        : cookie.host_only ? 'Yes' : 'No'
    },
    {
      label: 'Expires',
      value: formatDate(cookie.expires)
    },
    {
      label: 'Max-Age',
      value: cookie.max_age != null
        ? `${cookie.max_age} seconds`
        : '—'
    }
  ]

  const findings = cookie.findings || []

  return (

    <>

      <tr>

        <td className="cookie-name">
          {cookie.name}
        </td>

        <td>{displayFlag(cookie.secure)}</td>

        <td>{displayFlag(cookie.http_only)}</td>

        <td>{cookie.same_site}</td>

        <td>{cookie.type}</td>

        <td>
          <span className={
            `web-status ${statusClass(cookie.status)}`
          }>
            {cookie.status}
          </span>
        </td>

        <td>
          <button
            type="button"
            className="cookie-expand"
            aria-expanded={expanded}
            aria-label={`Details for ${cookie.name}`}
            onClick={onToggle}
          >
            {expanded ? '−' : '+'}
          </button>
        </td>

      </tr>

      {expanded && (

        <tr className="cookie-details-row">

          <td colSpan={7}>

            <div className="info-grid">

              {details.map(detail => (

                <div
                  className="info-card"
                  key={detail.label}
                >
                  <span>{detail.label}</span>
                  <strong>{detail.value ?? '—'}</strong>
                </div>

              ))}

            </div>

            {/* ==================== SECURITY FINDINGS ==================== */}

            <h4>Security Findings</h4>

            {findings.length > 0 ? (

              <CookieMessages items={findings} />

            ) : (

              <p className="web-present">
                No attribute warnings detected.
              </p>

            )}

            {/* ==================== COOKIE RECOMMENDATIONS ==================== */}

            {cookie.recommendations?.length > 0 && (

              <>

                <h4>Recommendations</h4>

                <CookieMessages items={cookie.recommendations} />

              </>

            )}

            {cookie.expired && (

              <p className="data-source">
                This cookie appears expired or intended for deletion.
                Recommendations for active cookies are not applied.
              </p>

            )}

          </td>

        </tr>

      )}

    </>

  )
}


// ==================== FINDINGS AND RECOMMENDATIONS ====================

function CookieMessages({ items }) {

  return (

    <ul className="cookie-findings">

      {items.map((item, index) => (

        <li key={index}>

          <span className={
            `cookie-severity cookie-severity-${item.severity || 'info'}`
          }>
            {item.severity || 'info'}
          </span>

          <span>{item.message}</span>

        </li>

      ))}

    </ul>

  )
}

export default CookieSecurity
