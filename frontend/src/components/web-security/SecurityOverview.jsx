function SecurityOverview({
  result,
  loading,
  error,
  targetURL,
  onURLChange,
  onCheck,
  onRefresh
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

        {/* TARGET URL */}

      <div className="web-target">

          <label htmlFor="web-target-url">

              Target URL

          </label>

          <input
            id="web-target-url"
            type="url"
            value={targetURL}
            placeholder="https://example.com/"
            disabled={loading}
            onChange={e =>
                onURLChange(e.target.value)
            }
          />

         <p className="data-source">
            HTTP and HTTPS entry points are analyzed
            using the same requested path.
         </p>

      </div>
      <div className="web-actions">

        <button
          className="web-check-button"
          disabled={loading}
          onClick={onCheck}
        >
          {loading
           ? 'Checking…'
          : 'Check Web Security'}
        </button>

        <button
          type="button"
          className="web-refresh"
          title="Force a new security check"
          aria-label="Force a new security check"
          disabled={loading || !result}
          onClick={onRefresh}
        >

          <svg
            width="20"
            height="20"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
            aria-hidden="true"
          >
            <path d="M20 11a8 8 0 1 0-2.3 6.7" />
            <path d="M20 4v7h-7" />
          </svg>

        </button>

      </div>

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
              <strong>{result.http_status ?? '—'}</strong>
            </div>

            <div className="info-card">
              <span>Connected IP</span>
              <strong>{result.connected_ip ?? '—'}</strong>
            </div>

            <div className="info-card">
              <span>Analyzed URL</span>
              <strong>{result.http_status != null ? result.url : '—'}</strong>
            </div>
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

            Source: {result.source}

            {' · '}

            <span className={
              result.cached
                ? 'web-cache-hit'
                : 'web-cache-live'
            }>
              {result.cached
                ? 'Cached lookup'
                : 'Live lookup'}
            </span>

            {' · '}

            Checked: {new Date(
              result.checked_at
              ).toLocaleString('en-GB')}

          </p>

          <p className="data-source">
             Results are cached for 20 minutes per target path.
            </p>

        </>

      )}

    </section>

  )
}

export default SecurityOverview