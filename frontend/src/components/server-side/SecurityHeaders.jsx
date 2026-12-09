function SecurityHeaders({ headers, summary, loading }) {

  const statistics = [
    {
      label: 'Present',
      value: summary?.present,
      className: 'web-present'
    },
    {
      label: 'Missing',
      value: summary?.missing,
      className: 'web-missing'
    },
    {
      label: 'Review Required',
      value: summary?.review,
      className: 'web-review'
    },
    {
      label: 'Covered by CSP',
      value: summary?.covered,
      className: 'web-present'
    }
  ]

  // ==================== STATUS DISPLAY ====================

  function statusClass(status) {

    switch (status) {

      case 'Present':
      case 'Covered by CSP':
        return 'web-present'

      case 'Missing':
        return 'web-missing'

      case 'Review required':
        return 'web-review'

      default:
        return 'web-unknown'

    }
  }

  // ==================== SECURITY HEADERS ====================

  return (

    <div className="web-headers-content">

      <p className="panel-description">
        Browser security policies and HTTP
        response protection mechanisms.
      </p>

      {!headers && (

        <p className="pending">
          {loading
            ? 'Retrieving security headers…'
            : 'No security header results available.'}
        </p>

      )}

      {/* ==================== HEADER STATISTICS ==================== */}

      {summary && (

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

      )}

      {/* ==================== HEADERS TABLE ==================== */}

      {headers && (

        <div className="dns-table-wrapper">

          <table className="web-header-table">

            <thead>

              <tr>
                <th>Header</th>
                <th>Status</th>
                <th>Value</th>
                <th>Purpose</th>
              </tr>

            </thead>

            <tbody>

              {headers.map(header => (

                <tr key={header.name}>

                  <td>{header.name}</td>

                  <td>

                    <span
                      className={
                        `web-status ${statusClass(header.status)}`
                      }
                    >
                      {header.status}
                    </span>

                  </td>

                  <td className="web-header-value">
                    {header.value || '—'}
                  </td>

                  <td>{header.description}</td>

                </tr>

              ))}

            </tbody>

          </table>

        </div>

      )}

      <p className="data-source">
        Header presence alone does not establish
        that a website is secure.
      </p>

    </div>

  )
}

export default SecurityHeaders