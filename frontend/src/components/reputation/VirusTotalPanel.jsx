import { PanelCheckStatus } from '../shared/AnalysisStatus'
import DocLink from '../shared/DocLink'
import AnalysisState from '../shared/AnalysisState'
import VirusTotalReport from './VirusTotal'

function VirusTotalPanel({ expanded, onToggle, consent, virusTotal }) {
  const { url, setUrl, reports, active, setActive, pending, lookup } = virusTotal

  return (
    <section id="rep-virustotal" className="panel rep-provider rep-virustotal">
      <DocLink anchor="rep-virustotal" />
      <button
        className="rep-panel-toggle"
        type="button"
        aria-expanded={expanded}
        aria-controls="vt-details"
        onClick={onToggle}
      >
        <span>VirusTotal<PanelCheckStatus anchor="rep-virustotal"/></span>
        <span>{expanded ? '−' : '+'}</span>
      </button>

      {expanded && (
        <div id="vt-details">
          <p className="panel-description">
            Investigate domain reputation or
            check a specific public URL.
          </p>

          <div className="rep-actions">
            <input
              aria-label="Public URL to check"
              value={url}
              disabled={!!pending}
              onChange={e => setUrl(e.target.value)}
            />

            <button
              disabled={!!pending || !consent || !url.trim()}
              onClick={() => lookup('url')}
            >
              {pending === 'url' ? 'Checking…' : 'Check URL'}
            </button>
          </div>

          <div className="rep-views">
            {['domain', 'url'].map(kind => (
              <button
                key={kind}
                type="button"
                className={active === kind ? 'rep-active' : ''}
                onClick={() => setActive(kind)}
              >
                {kind === 'domain' ? 'Domain report' : 'URL report'}
              </button>
            ))}

            <button
              type="button"
              className="rep-refresh"
              title="Refresh selected report"
              aria-label="Refresh selected report"
              disabled={!!pending || !consent || !reports[active]?.target}
              onClick={() => lookup(active, true)}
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

          {pending === active && (
            <AnalysisState kind="loading">Retrieving VirusTotal results…</AnalysisState>
          )}

          <VirusTotalReport
            key={active + (reports[active]?.target || '')}
            report={reports[active]}
          />
        </div>
      )}
    </section>
  )
}

export default VirusTotalPanel
