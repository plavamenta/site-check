import { securityOverviewState } from '../../utils/securityFindings'
import { ExportButtons } from '../shared/ExportButtons'
import { buildServerExport } from '../../utils/resultExport'

const levels = [
  ['critical', 'Critical'], ['high', 'High'], ['warning', 'Warning'], ['info', 'Informational']
]

export default function SecurityOverview({ domain, result, supplemental, loading, onOpen }) {
  const { findings, coverage, attempted, available, counts } = securityOverviewState(result, supplemental)
  const exportData = buildServerExport(domain, result, supplemental, findings, coverage)
  return (
    <div className="web-overview-content">
      {result && (
        <div className="info-grid">
          <div className="info-card"><span>HTTP status</span><strong>{result.http_status ?? '—'}</strong></div>
          <div className="info-card"><span>Connected IP</span><strong>{result.connected_ip ?? '—'}</strong></div>
          <div className="info-card"><span>Analyzed URL</span><strong>{result.url || '—'}</strong></div>
        </div>
      )}
      {result?.response_scheme === 'http' && <p className="web-review">The analyzed response was served over unencrypted HTTP.</p>}
      {result?.analysis_warning && <p className="web-review">{result.analysis_warning}</p>}
      <div className="sitecheck-severity-grid">
        {levels.map(([level, label]) => (
          <div className={'sitecheck-severity ' + (available ? 'sitecheck-' + level : 'sitecheck-unchecked')} key={level}>
            <span>{label}</span><strong>{counts[level] ?? '—'}</strong>
          </div>
        ))}
      </div>
      {!available ? (
        <p className="pending">{loading ? 'Analyzing…' : attempted ? 'No usable observations yet. Review incomplete checks and retry.' : 'Run the URL check or select an additional analysis.'}</p>
      ) : findings.length ? (
        <div className="sitecheck-compact-table">
          <table>
            <thead><tr><th>Severity</th><th>Finding</th><th>Evidence</th><th>Recommendation</th></tr></thead>
            <tbody>{findings.map((finding, i) => (
              <tr key={i}>
                <td><span className={'sitecheck-pill sitecheck-' + finding.severity}>{levels.find(([l]) => l === finding.severity)[1]}</span></td>
                <td><button type="button" className="web-summary-link" onClick={() => onOpen(finding.panel)}>{finding.title}</button></td>
                <td>{finding.evidence}</td><td>{finding.recommendation || 'Review the source panel.'}</td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      ) : <p className="pending">No findings in the observations collected so far. This is not a security clearance.</p>}
      <h4>Analysis coverage</h4>
      <div className="sitecheck-coverage">
        {coverage.map(item => (
          <button key={item.name} type="button" onClick={() => onOpen(item.panel)}>
            <strong>{item.name}</strong><small>{item.status}</small>
          </button>
        ))}
      </div>
      <ExportButtons name={domain + '-server-side'} data={exportData.json} rows={exportData.csv} disabled={!available} />
      <p className="data-source">Severity reflects observed configuration, not proven exploitability. Unchecked and incomplete analyses are not counted as secure. Extra checks are run on demand.</p>
    </div>
  )
}
