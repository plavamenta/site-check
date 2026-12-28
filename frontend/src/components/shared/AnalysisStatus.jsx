import { useState } from 'react'
import { useLocation, Link } from 'react-router'
import { useAllAnalysisStatuses } from '../../hooks/useAnalysisStatus'
import { summarizeChecks, tabCoverage } from '../../utils/analysisStatus'
import { ANALYSIS_TABS } from '../../utils/workspaceSections'
import { formatDateTime } from '../../utils/formatters'
import StatusMark from './StatusMark'
import { openPanel } from '../../utils/openPanel'

export function AnalysisLink({ domain, tab, panel, children }) {
  const { state } = useLocation()
  return <Link to={'/scan/' + encodeURIComponent(domain) + '/' + tab + (panel ? '#' + panel : '')}
    state={state}>{children}</Link>
}

export function StatusTable({ domain, tab, rows, compact = false }) {
  return <div className="sitecheck-compact-table workspace-status-table"><table>
    <thead><tr><th>Analysis</th><th>Status</th>{!compact && <th>Target / observation</th>}<th>Checked at (UTC)</th></tr></thead>
    <tbody>{rows.map(row => <tr key={row.id}>
      <td>{compact ? row.panel ? <button type="button" className="workspace-text-button" onClick={() => openPanel(row.panel)}>{row.label}</button> : row.label
        : <AnalysisLink domain={domain} tab={row.reportKey ? 'report' : tab} panel={row.reportKey ? 'report-' + row.reportKey : row.panel}>{row.label}</AnalysisLink>}</td>
      <td><StatusMark status={row.status} cached={row.cached}/></td>
      {!compact && <td>{row.target && <div>{row.target}</div>}{row.detail || '—'}</td>}
      <td>{formatDateTime(row.checkedAt, { utc: true, compact: true, fallback: '—' })}</td>
    </tr>)}</tbody>
  </table></div>
}

export function CompactAnalysisStatus({ tab, domain }) {
  const checks = useAllAnalysisStatuses()
  const rows = tabCoverage(tab, checks[tab])
  const state = summarizeChecks(rows)
  const [open, setOpen] = useState(false)
  if (!rows.length) return null
  return <div className="compact-analysis-status">
    <button type="button" className="compact-status-button" aria-expanded={open} aria-label={'Analysis Status: ' + state.observed + ' completed checks'} title="Open Analysis Status" onClick={() => setOpen(v => !v)}>
      <StatusMark status={state.status} iconOnly /> <span>{state.observed}/{rows.filter(r => r.status !== 'not_available').length} completed</span>
    </button>
    {open && <div className="compact-status-popover">
      <div className="workspace-heading-row"><h3>Analysis Status</h3><button type="button" onClick={() => setOpen(false)} aria-label="Close analysis status">×</button></div>
      <StatusTable domain={domain} tab={tab} rows={rows} compact />
      <p className="data-source">Completed describes execution, not security.</p>
    </div>}
  </div>
}

export function AllAnalysisStatus({ domain, registered }) {
  const local = useAllAnalysisStatuses()
  const checks = registered || local
  return <div className="analysis-status-groups">
    {ANALYSIS_TABS.map(({ to, label }) => {
      const rows = tabCoverage(to, checks[to])
      const state = summarizeChecks(rows)
      return <details key={to} className="workspace-status-group">
        <summary><span>{label}</span><span className="workspace-status-right"><span>{state.observed}/{rows.filter(r => r.status !== 'not_available').length}</span><StatusMark status={state.status}/></span></summary>
        <StatusTable domain={domain} tab={to} rows={rows} />
      </details>
    })}
  </div>
}

// Associate panels with their real registered checks. Related subpanels that
// reuse a response share the check's execution status, not its finding severity.
export function PanelCheckStatus({ anchor }) {
  const checks = useAllAnalysisStatuses()
  if (!anchor) return null
  let matches = ANALYSIS_TABS.flatMap(tab => tabCoverage(tab.to, checks[tab.to]).filter(row => row.panel === anchor))
  if (!matches.length && anchor.startsWith('client-')) matches = tabCoverage('client-side', checks['client-side'])
  if (!matches.length && ['web-panel-policies', 'web-panel-information', 'web-panel-blocked-headers'].includes(anchor)) matches = tabCoverage('server-side', checks['server-side']).filter(row => row.id === 'headers')
  if (anchor === 'web-panel-overview') matches = tabCoverage('server-side', checks['server-side'])
  if (!matches.length) return null
  const { status } = summarizeChecks(matches)
  const attempted = matches.filter(row => !['not_checked', 'checking', 'not_available'].includes(row.status))
  return <span className="panel-check-status"><StatusMark status={status} cached={attempted.length > 0 && attempted.every(row => row.cached === true)} /></span>
}
