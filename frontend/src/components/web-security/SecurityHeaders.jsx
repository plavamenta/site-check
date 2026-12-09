function SecurityHeaders({ headers, loading }) {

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

  return (

    <section className="panel web-security-panel">

      <h3>HTTP Security Headers</h3>

      <p className="panel-description">
        Browser security policies and HTTP
        response protection mechanisms.
      </p>

      {!headers && (

        <p className="pending">
          {loading
            ? 'Retrieving security headers…'
            : 'Run a web security check to view results.'}
        </p>

      )}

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

    </section>

  )
}

export default SecurityHeaders