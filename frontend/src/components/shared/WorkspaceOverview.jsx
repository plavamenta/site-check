import { CheckAllButton, CheckAllStatus } from './CheckAllControls'
import { TAB_ACCENTS, coverageAccent, metricAccent } from '../../utils/overviewAccents'
import { useTabAnalysis } from '../../hooks/useAnalysisStatus'
import { STATUS_LABELS } from '../../utils/analysisStatus'
import { formatDateTime } from '../../utils/formatters'
import { ExportButtons } from './ExportButtons'
import AnalysisState from './AnalysisState'

export function LastAnalysis({ value }) {
  return <p className="analysis-last-checked data-source">Last analysis: {formatDateTime(value, { utc: true, compact: true, fallback: '—' })}</p>
}
function openPanel(id) {
  const panel = document.getElementById(id)
  if (!panel) return
  const toggle = panel.querySelector(':scope > .domain-panel-toggle, :scope > .client-panel-toggle')
  if (toggle?.getAttribute('aria-expanded') === 'false') toggle.click()
  requestAnimationFrame(() => {
    toggle?.focus({ preventScroll: true })
    panel.scrollIntoView({ behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' })
  })
}

export default function WorkspaceOverview({ tab, title, metrics = [], findings: localFindings = [], target, notice }) {
  const state = useTabAnalysis(tab)
  const findings = [...localFindings, ...state.coverage.flatMap(row => JSON.parse(row.findingsJSON || "[]"))]
  const cards = metrics.length ? metrics : [
    { label: 'Observed checks', value: state.attempted ? state.observed : null },
    { label: 'Incomplete checks', value: state.attempted ? state.incomplete : null },
    { label: 'Checks not run', value: state.attempted ? state.unchecked : null },
    { label: 'Running checks', value: state.attempted ? state.pending : null }
  ]
  const exportable = state.observed > 0 || findings.length > 0 || (state.coverage.some(row => row.status === 'partial') && metrics.some(card => card.value != null))
  const report = { scope: tab, target, checked_at: state.lastChecked, metrics: cards,
    coverage: state.coverage.map(row => ({ id: row.id, label: row.label, status: row.status, checkedAt: row.checkedAt, detail: row.detail })), findings }
  const rows = [['Section', 'Status', 'Observation', 'Details'],
    ...cards.map(row => ['Summary', '', row.label, row.value]),
    ...state.coverage.map(row => ['Coverage', STATUS_LABELS[row.status], row.label, row.detail || row.checkedAt || '']),
    ...findings.map(row => ['Finding', row.severity, row.title, row.detail])]
  return <section className="panel workspace-overview" data-tab={tab} style={{ '--overview-accent': TAB_ACCENTS[tab] }}>
    <div className="workspace-overview-heading">
      <h3>{title}</h3>
      <span className={'analysis-state-label analysis-label-' + state.status}>{STATUS_LABELS[state.status]}</span>
    </div>
    <LastAnalysis value={state.lastChecked} />
    <div className="sitecheck-severity-grid workspace-metrics">
      {cards.map((card, index) => <div key={card.label} className={'sitecheck-severity ' + (card.value == null ? 'sitecheck-unchecked' : card.tone || 'sitecheck-info')} style={{ '--metric-accent': metricAccent(tab, index) }}>
        <span>{card.label}</span><strong>{typeof card.value === 'number' ? card.value.toLocaleString() : card.value ?? '—'}</strong>
      </div>)}
    </div>
    {notice && <p className="data-source">{notice}</p>}
    {state.pending > 0 && findings.length > 0 && <AnalysisState kind="loading">Additional checks in progress…</AnalysisState>}
    {findings.length > 0 ? <div className="sitecheck-compact-table"><table>
      <thead><tr><th>Severity</th><th>Finding</th><th>Evidence</th></tr></thead>
      <tbody>{findings.map((item, i) => <tr key={i}>
        <td><span className={'sitecheck-pill sitecheck-' + (['Warning', 'Review'].includes(item.severity) ? 'warning' : 'info')}>{item.severity}</span></td>
        <td>{item.panel ? <button className="web-summary-link" type="button" onClick={() => openPanel(item.panel)}>{item.title}</button> : item.title}</td><td>{item.detail}</td>
      </tr>)}</tbody>
    </table></div> : state.status === 'checking' ? <AnalysisState kind="loading">Analysis in progress…</AnalysisState>
      : <AnalysisState>{state.status === 'not_available' ? 'This analysis is not implemented yet.'
        : !state.attempted ? 'Run a check to collect observations.'
        : state.status === 'partial' ? 'Analysis is incomplete. Review coverage below.' : state.observed ? 'No additional findings in the collected checks. This does not establish safety.'
        : 'No usable results yet. Review incomplete checks.'}</AnalysisState>}
    <h4>Analysis coverage <small className="data-source">{state.observed} / {state.coverage.length} checks observed</small></h4>
    <div className="sitecheck-coverage workspace-coverage">
      {state.coverage.map(row => {
        const content = <><strong>{row.label}</strong><span className={'analysis-state-label analysis-label-' + row.status}>{STATUS_LABELS[row.status]}</span>
          {row.detail && <small>{row.detail}</small>}</>
        const style = { '--coverage-accent': coverageAccent(tab, row.panel) }
        return row.panel ? <button type="button" style={style} key={row.id} onClick={() => openPanel(row.panel)}>{content}</button>
          : <div className="workspace-coverage-tile" style={style} key={row.id}>{content}</div>
      })}
    </div>
    {tab !== 'threat-hunting' ? <ExportButtons name={(target || 'sitecheck') + '-' + tab + '-overview'} data={report} rows={rows} disabled={!exportable}
      action={<CheckAllButton />} /> : <div className="sitecheck-export sitecheck-export-controls"><CheckAllButton disabled /></div>}
    <CheckAllStatus />
    <p className="data-source">Only collected observations are shown; unchecked or incomplete tests are not proof of security.</p>
  </section>
}
