import { useState } from 'react'
import { summaryChecks, reportSummaryMetrics, mergeFindings, findingsConclusion, severityLevel, SEVERITY_LABELS } from '../utils/investigationSummary'
import { recentActivity } from '../utils/activity'
import { useLocation, useParams } from 'react-router'
import { useAllAnalysisStatuses, useAnalysisActivity } from '../hooks/useAnalysisStatus'
import { useNetworkInventory } from '../hooks/useNetworkInventory'
import { useReportRun } from '../hooks/useReportRun'
import { ANALYSIS_TABS } from '../utils/workspaceSections'
import { summarizeChecks, countsLabel, countResults, tabCoverage, lastAnalysisTime } from '../utils/analysisStatus'
import { TAB_ACCENTS } from '../utils/overviewAccents'
import { getInitialTargetURL, omittedURLNotice } from '../utils/analysisTarget'
import { formatDateTime } from '../utils/formatters'
import WorkspaceWindow from '../components/shared/WorkspaceWindow'
import { AllAnalysisStatus, AnalysisLink } from '../components/shared/AnalysisStatus'
import StatusMark from '../components/shared/StatusMark'
import QuickScan from '../components/shared/QuickScan'
import FindingExplanation from '../components/shared/FindingExplanation'

const TOP_FINDINGS = 5
const PILL = { critical: 'critical', high: 'high', warning: 'warning', review: 'warning', informational: 'info', low: 'info' }

export default function InvestigationSummary() {
  const { domain } = useParams()
  const { state } = useLocation()
  const { scope, registeredDomain } = useNetworkInventory()
  const checks = useAllAnalysisStatuses()
  const { report } = useReportRun()
  const activityLog = useAnalysisActivity()
  const [showAll, setShowAll] = useState(false)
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
  const labels = Object.fromEntries(sections.map(section => [section.to, section.label]))
  const findings = mergeFindings({ checks, overview: evidence, report, domain, scope })
    .map(finding => ({ ...finding, section: finding.tab === 'report' ? finding.section : labels[finding.tab] }))
  const certs = metric('general', 'Certificate endpoints')
  const verified = metric('general', 'Verified TLS endpoints')
  const reputation = metric('reputation', 'Provider results')
  const flagged = metric('reputation', 'VirusTotal domain flagged engines')
  const data = [
    ['Discovered subdomains', metric('discovery', 'Discovered hostnames') ?? reportMetrics.subdomains, evidence.discovery?.checkedAt ? 'discovery' : reportMetrics.subdomains != null ? 'report' : 'discovery'],
    ['Verified TLS endpoints', verified == null ? reportMetrics.tls : verified + ' / ' + (certs ?? '—'), verified == null && reportMetrics.tls != null ? 'report' : 'general'],
    ['Reputation · VirusTotal domain', flagged == null ? (reportMetrics.reputation ?? (reputation == null ? null : reputation + ' reports')) : flagged + ' flagged', flagged == null && reportMetrics.reputation != null ? 'report' : 'reputation']
  ]
  const collected = data.filter(([, value]) => value != null)
  const missing = data.filter(([, value]) => value == null)
  const activity = recentActivity({ log: activityLog, report, domain, labels })
  const time = value => formatDateTime(value, { utc: true, compact: true, fallback: '—' })
  return <div className="investigation-summary">
    <WorkspaceWindow label="INVESTIGATION_SUMMARY">
      <div className="workspace-heading-row summary-heading"><div><h1>{domain}</h1><p className="summary-target">{getInitialTargetURL(domain, state?.initialTargetURL)}</p></div>
        <StatusMark status={coverage.status}/></div>
      <div className="summary-target-meta"><span>Registered domain <strong>{registeredDomain || '—'}</strong></span><span>Investigation scope <strong>{scope}</strong></span><span>Last analysis <strong>{time(latest)}</strong></span></div>
      {omittedURLNotice(state || {}) && <p className="target-normalization-notice" role="status">{omittedURLNotice(state || {})}</p>}
      {coverage.attempted && <section className="summary-findings" aria-labelledby="summary-findings-title">
        <h2 id="summary-findings-title">Security findings</h2>
        <p className="summary-conclusion">{findingsConclusion(findings, coverage.observed)}</p>
        {findings.length > 0 && <p className="data-source">From completed checks only. A finding is an observation to review, not proof of compromise.</p>}
        {findings.length > 0 && <ul className="summary-finding-list">
          {findings.slice(0, showAll ? findings.length : TOP_FINDINGS).map((f, index) => <li key={index} data-level={severityLevel(f.severity)}>
            <div className="summary-finding-head">
              <span className={'sitecheck-pill sitecheck-' + PILL[severityLevel(f.severity)]}>{SEVERITY_LABELS[severityLevel(f.severity)]}</span>
              <AnalysisLink domain={domain} tab={f.tab} panel={f.panel}>{f.title}</AnalysisLink>
              <small className="data-source">{f.section}</small>
            </div>
            <p>{f.detail || f.evidence || '—'}{f.target && <small className="data-source"> · {f.target}</small>}</p>
            <FindingExplanation finding={f}/>
          </li>)}
        </ul>}
        {findings.length > TOP_FINDINGS && <button type="button" className="workspace-text-button" aria-expanded={showAll} onClick={() => setShowAll(v => !v)}>{showAll ? 'Show top ' + TOP_FINDINGS : 'Show all ' + findings.length + ' findings'}</button>}
      </section>}
      <QuickScan key={domain + ' ' + scope} domain={domain} scope={scope} />
      {!coverage.attempted && <div className="summary-start">
        <span className="data-source">Nothing has run yet. Or start with:</span>
        <AnalysisLink domain={domain} tab="general">Domain Intelligence</AnalysisLink>
        <AnalysisLink domain={domain} tab="report">Report Builder</AnalysisLink>
      </div>}
    </WorkspaceWindow>
    {coverage.attempted && <WorkspaceWindow label="CHECKS_PERFORMED">
      <h2>Checks performed</h2>
      <p className="summary-counts">{countsLabel(coverage)}</p>
      {activity.length > 0 && <div className="summary-activity"><h3>Last activity</h3>
        <ul>{activity.map(entry => <li key={entry.key}>
          <AnalysisLink domain={domain} tab={entry.tab}>{entry.title}</AnalysisLink>
          <span className="data-source">{entry.source} · {time(new Date(entry.at).toISOString())}</span>
          <span>{entry.outcome}</span>
        </li>)}</ul>
      </div>}
      {collected.length > 0 && <div className="summary-metrics">{collected.map(([label, value, tab]) => <AnalysisLink key={label} domain={domain} tab={tab}>
        <div style={{ '--summary-accent': TAB_ACCENTS[tab] || '#b2a0e8' }} className="summary-metric"><span>{label}</span><strong>{value}</strong></div>
      </AnalysisLink>)}</div>}
      {missing.length > 0 && <p className="data-source summary-missing">Not collected yet: {missing.map(([label, , tab], index) => <span key={label}>{index > 0 && ', '}<AnalysisLink domain={domain} tab={tab}>{label}</AnalysisLink></span>)}</p>}
      <h3>By module</h3>
      <AllAnalysisStatus domain={domain} registered={merged}/>
      <p className="data-source">Sections can share a single API request. Optional checks may remain unstarted. Cached is an additional label; partial or failed checks are not completed. Coverage is not a security verdict.</p>
    </WorkspaceWindow>}
    {report && <WorkspaceWindow label="LATEST_REPORT">
      <div className="workspace-heading-row"><h2>Latest generated report</h2><AnalysisLink domain={domain} tab="report">Open report</AnalysisLink></div>
      <p>{report.results.length} selected sections · {report.target_url} · {report.investigation_scope}</p>
      <p className="data-source">{time(report.generated_at)} · {countsLabel(countResults(report.results))} · Report-only evidence links to the generated report; existing tab observations are not replaced.</p>
    </WorkspaceWindow>}
  </div>
}
