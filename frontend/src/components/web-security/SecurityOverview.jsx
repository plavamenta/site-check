function SecurityOverview({
  result,
  loading,
  error,
  onCheck
}) {

  const statistics = [
    {
      label: 'Present',
      value: result?.summary?.present,
      className: 'web-present'
    },
    {
      label: 'Missing',
      value: result?.summary?.missing,
      className: 'web-missing'
    },
    {
      label: 'Review Required',
      value: result?.summary?.review,
      className: 'web-review'
    },
    {
      label: 'Covered by CSP',
      value: result?.summary?.covered,
      className: 'web-present'
    }
  ]

  return (

    <section className="panel web-security-panel">

      <h3>Security Overview</h3>

      <p className="panel-description">
        Analyze the security configuration of
        the website's HTTP response.
      </p>

      <button
        className="web-check-button"
        disabled={loading}
        onClick={onCheck}
      >
        {loading
          ? 'Checking…'
          : 'Check Web Security'}
      </button>

      {error && (
        <p className="error">{error}</p>
      )}

      {result && (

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

          <div className="info-grid">

            <div className="info-card">
              <span>HTTP Status</span>
              <strong>{result.http_status}</strong>
            </div>

            <div className="info-card">
              <span>Connected IP</span>
              <strong>{result.connected_ip}</strong>
            </div>

            <div className="info-card">
              <span>Protocol</span>
              <strong>HTTPS</strong>
            </div>

          </div>

          {result.is_redirect && (

            <p className="pending">
              The website returned a redirect.
              The results describe the initial response,
              not the destination page.
            </p>

          )}

          {result.http_status >= 400 && (

            <p className="pending">
              The server returned an error response.
              Its headers may differ from the normal page.
            </p>

          )}

          <p className="data-source">
            Source: {result.source}
            {' · '}
            {new Date(
              result.checked_at
            ).toLocaleString()}
          </p>

        </>

      )}

    </section>

  )
}

export default SecurityOverview