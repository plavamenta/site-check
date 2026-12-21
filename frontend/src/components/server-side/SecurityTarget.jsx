import ErrorNotice from '../shared/ErrorNotice'
function SecurityTarget({
  targetURL,
  onTargetChange,
  loading,
  error,
  onCheck
}) {
  return (
    <section className="web-target-panel">
      <div className="web-target-bar">
        <span>TARGET_URL</span>

        <div className="web-target-indicators">
          <span />
          <span />
          <span />
        </div>
      </div>

      <div className="web-target-content">
        <h3>Which URL are we investigating?</h3>

        <form
          className="web-target-actions"
          onSubmit={e => {
            e.preventDefault()
            onCheck()
          }}
        >
          <input
            type="url"
            aria-label="Target URL"
            value={targetURL}
            placeholder="Enter a URL..."
            disabled={loading}
            onChange={e => onTargetChange(e.target.value)}
          />

          <button
            type="submit"
            disabled={loading || !targetURL.trim()}
          >
            {loading ? 'CHECKING…' : 'CHECK'}
          </button>

          <button
            type="button"
            className="web-refresh"
            title="Refresh analysis"
            aria-label="Refresh analysis"
            disabled={loading || !targetURL.trim()}
            onClick={() => onCheck(true)}
          >
            ↻
          </button>
        </form>

        <p className="data-source">
          Enter a URL belonging to the selected hostname.
        </p>

        <p className="web-scope-notice">
          This section focuses on server-side HTTP responses.
          JavaScript-generated cookies, client-side redirects
          and other dynamic browser behavior will be covered
          under Client-Side Analysis.
        </p>

        {error && <ErrorNotice message={error} />}
      </div>
    </section>
  )
}

export default SecurityTarget
