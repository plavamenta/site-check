import ErrorNotice from './ErrorNotice'
import '../../styles/editorial-server-side.css'
function TargetURLPanel({
  targetURL,
  onTargetChange,
  loading,
  error,
  onCheck,
  scopeNotice,
  inputType = 'url',
  children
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
            type={inputType}
            inputMode="url"
            autoComplete="off"
            spellCheck={false}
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
          {scopeNotice}
        </p>

        {error && <ErrorNotice message={error} />}
        {children}
      </div>
    </section>
  )
}

export default TargetURLPanel
