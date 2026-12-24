import { buildSecurityFindings, securityCoverage } from '../../utils/securityFindings'
import { ExportButtons } from '../shared/ExportButtons'
import { buildServerExport } from '../../utils/resultExport'

const levels = [
  ['critical', 'Critical'], ['high', 'High'], ['warning', 'Warning'], ['info', 'Informational']
]

export default function SecurityOverview({ domain, result, supplemental, loading, onOpen }) {
  const findings = buildSecurityFindings(result, supplemental)
  const coverage = securityCoverage(result, supplemental)
  const available = Boolean(result || Object.values(supplemental || {}).some(Boolean))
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
      {result?.analysis_warning && <p className="web-review">{result.analysis_warning}</p>}
      <div className="sitecheck-severity-grid">
        {levels.map(([level, label]) => (
          <div className={'sitecheck-severity sitecheck-' + level} key={level}>
            <span>{label}</span><strong>{findings.filter(f => f.severity === level).length}</strong>
          </div>
        ))}
      </div>
      {!available ? (
        <p className="pending">{loading ? 'Analyzing…' : 'Run the URL check or select an additional analysis.'}</p>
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
