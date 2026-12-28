import DocLink from './DocLink'
import { CompactAnalysisStatus } from './AnalysisStatus'
import { ANALYSIS_TABS } from '../../utils/workspaceSections'
import ErrorNotice from './ErrorNotice'
import { switchTargetScheme } from '../../utils/analysisTarget'
function TargetURLPanel({
  domain,
  tab,
  targetURL,
  onTargetChange,
  loading,
  error,
  onCheck,
  inputType = 'url',
  children
}) {
  const scheme = /^https?:\/\//i.exec(targetURL.trim())?.[0].slice(0, -3).toLowerCase()
  return (
    <section className="web-target-panel">
      <div className="web-target-bar">
        <span>{ANALYSIS_TABS.find(item => item.to === tab)?.label.toUpperCase() || 'TARGET_URL'}</span>

        <div className="workspace-window-tools"><DocLink anchor={tab === 'server-side' ? 'web-panel-overview' : tab === 'client-side' ? 'client-results' : 'script-inventory'} /><CompactAnalysisStatus tab={tab} domain={domain}/><div className="web-target-indicators">
          <span />
          <span />
          <span />
        </div></div>
      </div>

      <div className="web-target-content">
        <div className="unified-target-heading"><h1>{domain}</h1>
        <div className="web-target-protocol">
          {['http', 'https'].map(protocol => (
            <button key={protocol} type="button" disabled={loading || !scheme}
              aria-pressed={scheme === protocol}
              onClick={() => onTargetChange(switchTargetScheme(targetURL, protocol))}>
              {protocol.toUpperCase()}
            </button>
          ))}
        </div>
        </div>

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
          Enter a URL belonging to this hostname.{tab === 'client-side' || tab === 'threat-hunting' ? ' · Complete reports may be reused for up to 10 minutes.' : ''}{scheme === 'http' ? ' · Unencrypted HTTP' : ''}
        </p>



        {error && <ErrorNotice message={error} />}
        {children}
      </div>
    </section>
  )
}

export default TargetURLPanel
