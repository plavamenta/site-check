import { useLocation, Link } from 'react-router'
import { useAllAnalysisStatuses } from '../../hooks/useAnalysisStatus'
import { summarizeChecks, startedLabel, countsLabel, tabCoverage, panelCoverage } from '../../utils/analysisStatus'
import { ANALYSIS_TABS } from '../../utils/workspaceSections'
import { formatDateTime } from '../../utils/formatters'
import StatusMark from './StatusMark'

export function AnalysisLink({ domain, tab, panel, children }) {
  const { state } = useLocation()
  return <Link to={'/scan/' + encodeURIComponent(domain) + '/' + tab + (panel ? '#' + panel : '')}
    state={state}>{children}</Link>
}

function StatusTable({ domain, tab, rows }) {
  return <div className="sitecheck-compact-table workspace-status-table"><table>
    <thead><tr><th>Analysis</th><th>Status</th><th>Target / observation</th><th>Checked at (UTC)</th></tr></thead>
    <tbody>{rows.map(row => <tr key={row.id}>
      <td><AnalysisLink domain={domain} tab={row.reportKey ? 'report' : tab} panel={row.reportKey ? 'report-' + row.reportKey : row.panel}>{row.label}</AnalysisLink></td>
      <td><StatusMark status={row.status} cached={row.cached}/>{row.reason && <small className="status-reason">{row.reason}</small>}</td>
      <td>{row.target && <div>{row.target}</div>}{row.detail || '—'}</td>
      <td>{formatDateTime(row.checkedAt, { utc: true, compact: true, fallback: '—' })}</td>
    </tr>)}</tbody>
  </table></div>
}

export function AllAnalysisStatus({ domain, registered }) {
  const local = useAllAnalysisStatuses()
  const checks = registered || local
  return <div className="analysis-status-groups">
    {ANALYSIS_TABS.map(({ to, label }) => {
      const rows = tabCoverage(to, checks[to])
      const state = summarizeChecks(rows)
      return <details key={to} className="workspace-status-group">
        <summary><span>{label}</span><span className="workspace-status-right"><span className="status-counts">{countsLabel(state)}</span><StatusMark status={state.status} label={startedLabel(state)}/></span></summary>
        <StatusTable domain={domain} tab={to} rows={rows} />
      </details>
    })}
  </div>
}

// Associate panels with their real registered checks. Related subpanels that
// reuse a response share the check's execution status, not its finding severity.
export function PanelCheckStatus({ anchor }) {
  const checks = useAllAnalysisStatuses()
  const matches = panelCoverage(anchor, checks)
  if (!matches.length) return null
  const summary = summarizeChecks(matches)
  const attempted = matches.filter(row => !['not_checked', 'checking', 'not_available', 'started'].includes(row.status))
  return <span className="panel-check-status"><StatusMark status={summary.status} label={startedLabel(summary)} cached={attempted.length > 0 && attempted.every(row => row.cached === true)} /></span>
}
