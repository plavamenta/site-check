import RetryNotice from '../shared/RetryNotice'
import { STATUS_LABELS } from '../../utils/analysisStatus'
import StatusMark from '../shared/StatusMark'
import { useState } from 'react'
import { coverageAccent } from '../../utils/overviewAccents'
import { paginateFindings } from '../../utils/findingPagination'
import { CheckAllButton, CheckAllStatus } from '../shared/CheckAllControls'
import { useTabAnalysis, useOverviewEvidence } from '../../hooks/useAnalysisStatus'
import { LastAnalysis } from '../shared/WorkspaceOverview'
import AnalysisState from '../shared/AnalysisState'
import { securityOverviewState } from '../../utils/securityFindings'
import { ExportButtons } from '../shared/ExportButtons'
import { buildServerExport } from '../../utils/resultExport'

const levels = [
  ['critical', 'Critical'], ['high', 'High'], ['warning', 'Warning'], ['info', 'Informational']
]

export default function SecurityOverview({ domain, result, supplemental, loading, onOpen, checkDisabled }) {
  const { findings, attempted, available, counts } = securityOverviewState(result, supplemental)
  const analysis = useTabAnalysis('server-side')
  useOverviewEvidence('server-side', { target: result?.api?.target || domain, metrics: levels.map(([key, label]) => ({ label, value: counts[key] ?? null })), findings: findings.map(item => ({ ...item, detail: item.evidence, panel: 'web-panel-' + item.panel })), checkedAt: analysis.lastChecked })
  const [requestedPage, setRequestedPage] = useState(1)
  const { page, totalPages, visible, start, end } = paginateFindings(findings, requestedPage)
  const coverage = analysis.coverage.map(row => ({ name: row.label, panel: row.panel.replace('web-panel-', ''), status: STATUS_LABELS[row.status] }))
  const exportData = buildServerExport(domain, result, supplemental, findings, coverage)
  return (
    <div className="web-overview-content">
      <LastAnalysis value={analysis.lastChecked} />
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
        <AnalysisState kind={loading ? 'loading' : 'empty'}>{loading ? 'Analyzing…' : attempted ? 'No usable observations yet. Review incomplete checks and retry.' : 'Run the URL check or select an additional analysis.'}</AnalysisState>
      ) : findings.length ? (
        <div className="sitecheck-compact-table">
          <table>
            <thead><tr><th>Severity</th><th>Finding</th><th>Evidence</th><th>Remediation</th></tr></thead>
            <tbody>{visible.map((finding, i) => (
              <tr key={i}>
                <td><span className={'sitecheck-pill sitecheck-' + finding.severity}>{levels.find(([l]) => l === finding.severity)[1]}</span></td>
                <td><button type="button" className="web-summary-link" onClick={() => onOpen(finding.panel)}>{finding.title}</button></td>
                <td>{finding.evidence}</td><td><details className="sitecheck-finding-details"><summary>Impact &amp; remediation</summary>
                  <dl><dt>Potential impact</dt><dd>{finding.potentialImpact}</dd>
                    <dt>Recommendation</dt><dd>{finding.recommendation}</dd>
                    <dt>Limitation</dt><dd>{finding.limitation}</dd></dl>
                </details></td>
              </tr>
            ))}</tbody>
          </table>
          {totalPages > 1 && <div className="pagination findings-pagination" aria-label="Finding pages">
            <button type="button" className="pagination-arrow pagination-prev" disabled={page === 1}
              aria-label="Previous findings" onClick={() => setRequestedPage(page - 1)} />
            <span className="pagination-counter">{start}–{end} of {findings.length}</span>
            <button type="button" className="pagination-arrow pagination-next" disabled={page === totalPages}
              aria-label="Next findings" onClick={() => setRequestedPage(page + 1)} />
          </div>}
        </div>
      ) : <AnalysisState>No findings in the observations collected so far. This is not a security clearance.</AnalysisState>}
      <h4>Analysis coverage <small className="data-source">{analysis.observed} / {analysis.total} sections completed</small></h4>
      <div className="sitecheck-coverage workspace-coverage">
        {analysis.coverage.map(row => {
          const panel = row.panel.replace('web-panel-', '')
          return <button key={row.id} type="button" style={{ '--coverage-accent': coverageAccent('server-side', panel) }} onClick={() => onOpen(panel)}>
            <strong>{row.label}</strong><StatusMark status={row.status} cached={row.cached}/>
          </button>
        })}
      </div>
      <RetryNotice tab="server-side" rows={analysis.coverage} />
      <ExportButtons name={domain + '-server-side'} data={exportData.json} rows={exportData.csv} disabled={!available} action={<CheckAllButton disabled={checkDisabled} />} />
      <CheckAllStatus />
      <p className="data-source">Severity reflects observed configuration, not proven exploitability. Unchecked and incomplete analyses are not counted as secure. Extra checks are run on demand.</p>
    </div>
  )
}
