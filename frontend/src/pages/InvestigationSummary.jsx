import { summaryChecks, reportSummaryMetrics } from '../utils/investigationSummary'
import { reportFindings } from '../utils/reportExport'
import { useLocation, useParams } from 'react-router'
import { useAllAnalysisStatuses } from '../hooks/useAnalysisStatus'
import { useNetworkInventory } from '../hooks/useNetworkInventory'
import { useReportRun } from '../hooks/useReportRun'
import { ANALYSIS_TABS } from '../utils/workspaceSections'
import { summarizeChecks, tabCoverage, lastAnalysisTime } from '../utils/analysisStatus'
import { TAB_ACCENTS } from '../utils/overviewAccents'
import { getInitialTargetURL } from '../utils/analysisTarget'
import { formatDateTime } from '../utils/formatters'
import WorkspaceWindow from '../components/shared/WorkspaceWindow'
import { AllAnalysisStatus, AnalysisLink } from '../components/shared/AnalysisStatus'
import StatusMark from '../components/shared/StatusMark'

const rank = { critical: 0, high: 1, warning: 2, review: 3, medium: 3, informational: 4, info: 4, low: 5 }
export default function InvestigationSummary() {
  const { domain } = useParams()
  const { state } = useLocation()
  const { scope, registeredDomain } = useNetworkInventory()
  const checks = useAllAnalysisStatuses()
  const { report } = useReportRun()
  const merged = summaryChecks(checks, report, domain, scope)
  const reportMetrics = reportSummaryMetrics(report, domain, scope)
  const sections = ANALYSIS_TABS.map(tab => ({ ...tab, rows: tabCoverage(tab.to, merged[tab.to]) }))
  const rows = sections.flatMap(s => s.rows).filter(row => row.status !== 'not_available')
  const coverage = summarizeChecks(rows)
  const latest = lastAnalysisTime(coverage.lastChecked, reportMetrics.time)
  const evidence = Object.fromEntries(sections.map(s => {
    try { return [s.to, JSON.parse(checks[s.to]?._overview?.json || 'null')] } catch { return [s.to, null] }
  }))
  // Scope-specific observations must not appear under another selected scope.
  for (const tab of ['discovery', 'network']) if (evidence[tab]?.target !== scope) evidence[tab] = null
  const metric = (tab, label) => evidence[tab]?.metrics?.find(m => m.label === label)?.value ?? null
  const findings = [...sections.flatMap(s => (evidence[s.to]?.findings || []).map(f => ({ ...f, tab: s.to, section: s.label, target: evidence[s.to]?.target }))),
    ...(report?.target === domain ? reportFindings(report).filter(f => {
      const row = report.results.find(r => r.key === f.key)
      return row && (!['discovery', 'network'].includes(row.tab) || report.investigation_scope === scope) && !evidence[row.tab]?.checkedAt
    }).map(f => ({ ...f, tab: 'report', panel: 'report-' + f.key, detail: f.evidence, target: report.target_url })) : [])]
    .sort((a, b) => (rank[String(a.severity).toLowerCase()] ?? 9) - (rank[String(b.severity).toLowerCase()] ?? 9))
  const certs = metric('general', 'Certificate endpoints')
  const verified = metric('general', 'Verified TLS endpoints')
  const reputation = metric('reputation', 'Provider results')
  const flagged = metric('reputation', 'VirusTotal domain flagged engines')
  const metrics = [
    ['Discovered subdomains', metric('discovery', 'Discovered hostnames') ?? reportMetrics.subdomains, evidence.discovery?.checkedAt ? 'discovery' : reportMetrics.subdomains != null ? 'report' : 'discovery'],
    ['Collected security findings', findings.length || (coverage.observed > 0 && Object.values(evidence).some(e => e?.checkedAt && e.findings?.length === 0) ? 0 : null), 'server-side'],
    ['Verified TLS endpoints', verified == null ? reportMetrics.tls : verified + ' / ' + (certs ?? '—'), verified == null && reportMetrics.tls != null ? 'report' : 'general'],
    ['Reputation · VirusTotal domain', flagged == null ? (reportMetrics.reputation ?? (reputation == null ? null : reputation + ' reports')) : flagged + ' flagged', flagged == null && reportMetrics.reputation != null ? 'report' : 'reputation']
  ]
  return <div className="investigation-summary">
    <WorkspaceWindow label="INVESTIGATION_SUMMARY">
      <div className="workspace-heading-row summary-heading"><div><h1>{domain}</h1><p className="summary-target">{getInitialTargetURL(domain, state?.initialTargetURL)}</p></div>
        <StatusMark status={coverage.status}/></div>
      <div className="summary-target-meta"><span>Registered domain <strong>{registeredDomain || '—'}</strong></span><span>Investigation scope <strong>{scope}</strong></span><span>Last analysis <strong>{formatDateTime(latest, { utc: true, compact: true, fallback: '—' })}</strong></span></div>
      <div className="summary-metrics">{metrics.map(([label, value, tab], index) => <AnalysisLink key={label} domain={domain} tab={tab}>
        <div style={{ '--summary-accent': TAB_ACCENTS[['discovery', 'server-side', 'general', 'reputation'][index]] || '#b2a0e8' }} className="summary-metric"><span>{label}</span><strong>{value ?? '—'}</strong></div>
      </AnalysisLink>)}</div>
      <div className="summary-coverage"><div className="workspace-heading-row"><h3>Analysis coverage</h3><span>{coverage.observed} / {rows.length} completed</span></div>
        <progress max={rows.length || 1} value={coverage.observed} aria-label="Analysis coverage"/>
        <div className="summary-section-grid">
          {sections.map(s => {
            const summary = summarizeChecks(s.rows)
            return <AnalysisLink key={s.to} domain={domain} tab={s.rows.some(r => r.reportKey) && !s.rows.some(r => !r.reportKey && !['not_checked','not_available'].includes(r.status)) ? 'report' : s.to}><div className="summary-section" style={{ '--summary-accent': TAB_ACCENTS[s.to] || '#b2a0e8' }}>
              <strong>{s.label}</strong><StatusMark status={summary.status}/><small>{summary.observed}/{s.rows.filter(row => row.status !== 'not_available').length} completed</small>
            </div></AnalysisLink>
          })}
        </div>
      </div>
      {coverage.attempted ? <p className="data-source">Coverage describes collected observations, not a security verdict. Optional checks may remain unstarted.</p>
        : <p className="data-source">No analyses started. Open an analysis section or use Generate Report to choose checks.</p>}
    </WorkspaceWindow>
    <WorkspaceWindow label="KEY_FINDINGS">
      <div className="workspace-heading-row"><h2>Key findings</h2>{findings.length > 0 && <span className="data-source">{Math.min(10, findings.length)} of {findings.length}</span>}</div>
      {findings.length ? <div className="sitecheck-compact-table"><table><thead><tr><th>Severity</th><th>Finding</th><th>Evidence / target</th><th>Section</th></tr></thead><tbody>
        {findings.slice(0, 10).map((f, index) => <tr key={index}><td><span className={'sitecheck-pill sitecheck-' + (['critical','high','warning','info'].includes(String(f.severity).toLowerCase()) ? String(f.severity).toLowerCase() : 'warning')}>{f.severity}</span></td>
          <td><AnalysisLink domain={domain} tab={f.tab} panel={f.panel}>{f.title}</AnalysisLink></td><td>{f.detail || f.evidence || '—'}<small className="data-source">{f.target}</small></td><td>{f.section}</td></tr>)}
      </tbody></table></div> : <p className="workspace-empty">{coverage.attempted ? 'No key findings in collected observations. This does not establish safety.' : 'Run an analysis to collect findings.'}</p>}
    </WorkspaceWindow>
    <WorkspaceWindow label="ANALYSIS_STATUS">
      <h2>Analysis Status</h2><AllAnalysisStatus domain={domain} registered={merged}/>
      <p className="data-source">Cached is an additional label; partial, blocked and unavailable are not completed checks.</p>
    </WorkspaceWindow>
    {report && <WorkspaceWindow label="LATEST_REPORT">
      <div className="workspace-heading-row"><h2>Latest generated report</h2><AnalysisLink domain={domain} tab="report">Open report</AnalysisLink></div>
      <p>{report.results.length} selected sections · {report.target_url} · {report.investigation_scope}</p>
      <p className="data-source">{formatDateTime(report.generated_at, { utc: true, compact: true })} · Report-only evidence links to the generated report; existing tab observations are not replaced.</p>
      <div className="summary-report-statuses">{Object.entries(report.results.reduce((acc, row) => ({ ...acc, [row.status]: (acc[row.status] || 0) + 1 }), {})).map(([status, count]) => <span key={status}>{count} {status.replaceAll('_',' ')}</span>)}</div>
    </WorkspaceWindow>}
  </div>
}
