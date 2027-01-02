import { Link, NavLink, useOutlet, useParams, useLocation} from 'react-router'
import { useEffect, useLayoutEffect, useState } from 'react'
import AnalysisStatusProvider from '../context/AnalysisStatusProvider'
import { useAllAnalysisStatuses } from '../hooks/useAnalysisStatus'
import { tabCoverage, summarizeChecks, startedLabel } from '../utils/analysisStatus'
import DomainInfoProvider from '../context/DomainInfoProvider'
import NetworkInventoryProvider from '../context/NetworkInventoryProvider'
import ReportRunProvider from '../context/ReportRunProvider'
import InvestigationProvider from '../context/InvestigationProvider'
import InvestigationBar from '../components/shared/InvestigationBar'
import SiteWarning from '../components/shared/SiteWarning'

import { ANALYSIS_TABS, WORKSPACE_TABS, URL_TABS } from '../utils/workspaceSections'
import StatusMark from '../components/shared/StatusMark'
import { setAnalysisInvestigation } from '../utils/analysisResults'
import { useReportRun } from '../hooks/useReportRun'
import { useNetworkInventory } from '../hooks/useNetworkInventory'
import { openPanel } from '../utils/openPanel'
import { useDocumentTitle } from '../hooks/useDocumentTitle'
import { isHostname } from '../utils/analysisTarget'
import NotFound from './NotFound'

function ReportTransferNotice({ tab }) {
  const { transfer } = useReportRun()
  const { targetHostname, scope } = useNetworkInventory()
  const rows = transfer?.domain === targetHostname &&
    (!['discovery', 'network'].includes(tab) || transfer.scope === scope)
    ? transfer.report.results.filter(row => row.tab === tab) : []
  if (!rows.length) return null
  const incomplete = rows.filter(row => !['ok','no_data'].includes(row.status))
  return <div className="report-transfer-notice">
    <span>Report evidence · {rows.length} selected sections · {new Date(transfer.report.generated_at).toLocaleString()}</span>
    {['server-side','client-side','threat-hunting'].includes(tab) && <span>{transfer.targetURL}</span>}
    {incomplete.length > 0 && <details><summary>{incomplete.length} partial / unavailable / failed sections</summary><ul>
      {incomplete.map(row => <li key={row.key}>{row.label}: {row.status.replaceAll('_', ' ')}{row.error?.message ? ' — ' + row.error.message : ''}</li>)}
    </ul></details>}
  </div>
}

function PersistentOutlet({ activeTab }) {

  const outlet = useOutlet()

  const [visited, setVisited] = useState({})

  if (
    activeTab &&
    outlet &&
    !Object.hasOwn(visited, activeTab)
  ) {

    setVisited(previous => ({
      ...previous,
      [activeTab]: outlet
    }))

  }

  if (!activeTab) {
    return outlet
  }

  return (

    <>

      {Object.entries(visited).map(([tab, element]) => (

        <div
          key={tab}
          hidden={tab !== activeTab}
          style={{
            display: tab === activeTab
              ? undefined
              : 'none'
          }}
        >

          {ANALYSIS_TABS.some(item => item.to === tab) && <ReportTransferNotice tab={tab}/>}
          {element}

        </div>

      ))}

    </>

  )
}

function StatusDot({ tab, checks }) {
  const coverage = tabCoverage(tab, checks[tab])
  const summary = summarizeChecks(coverage)
  return <StatusMark status={summary.status} label={startedLabel(summary)} iconOnly />
}

function DashboardNavigation({ activeTab, locationState }) {
  const checks = useAllAnalysisStatuses()
  const [open, setOpen] = useState(false)
  return <aside className="sidebar editorial-sidebar" data-menu-open={open}>
    <button className="editorial-mobile-menu" type="button" aria-expanded={open}
      aria-controls="editorial-navigation" onClick={() => setOpen(previous => !previous)}>
      <span><small>ANALYSIS SECTIONS</small><strong>{activeTab?.label || 'Investigation Summary'}</strong></span>
      <span className="mobile-menu-right">{ANALYSIS_TABS.some(tab => tab.to === activeTab?.to) && <StatusDot tab={activeTab.to} checks={checks} />}
        <span className="mobile-chevron" aria-hidden="true" /></span>
    </button>
    <div className="editorial-navigation" id="editorial-navigation">
      <div className="editorial-nav-main"><nav className="summary-navigation" aria-label="Investigation">
        <NavLink to="summary" state={locationState} onClick={() => setOpen(false)}>Investigation Summary</NavLink>
      </nav>
      <p className="editorial-eyebrow">ANALYSIS</p>
      <nav aria-label="Analysis sections">
        {ANALYSIS_TABS.map(({ to, label, child }) => (
          <NavLink key={to} to={to} state={locationState}
            className={child ? 'editorial-subtab' : undefined}
            onClick={() => {
              setOpen(false)
              if (activeTab?.to !== to) window.scrollTo({ top: 0, behavior: 'auto' })
            }}>
            <span className="editorial-nav-label">{label}</span>
            <StatusDot tab={to} checks={checks} />
          </NavLink>
        ))}
      </nav>
      <nav className="report-navigation" aria-label="Report">
        <NavLink to="report" state={locationState} onClick={() => setOpen(false)}>Generate Report</NavLink>
      </nav>
      <Link className="editorial-new" to="/">← New analysis</Link>
      </div>
      <nav className="documentation-navigation" aria-label="Help">
        <NavLink to="documentation" state={locationState} onClick={() => setOpen(false)}>Documentation</NavLink>
      </nav>
    </div>
  </aside>
}

function DashboardWorkspace({ domain }) {
  const { pathname, state, hash } = useLocation()
  const activeTab = WORKSPACE_TABS.find(tab => pathname.split('/').filter(Boolean).at(-1) === tab.to)
  const sectionName = activeTab?.label || 'Investigation Summary'
  const customWindow = URL_TABS.includes(activeTab?.to) || ['summary', 'report', 'documentation'].includes(activeTab?.to)
  useDocumentTitle(domain)

  useEffect(() => {
    if (!hash || activeTab?.to === 'documentation') return
    let cancelled = false
    let timer
    let attempts = 0
    const find = () => {
      if (cancelled) return
      const id = hash.slice(1)
      if (document.getElementById(id)) openPanel(id)
      else if (++attempts < 80) timer = setTimeout(find, 100)
    }
    timer = setTimeout(find, 50)
    return () => { cancelled = true; clearTimeout(timer) }
  }, [hash, pathname, activeTab?.to])

  return (
    <div className="dashboard editorial-dashboard">
      <header className="editorial-topbar">
        <Link to="/" className="editorial-brand">Site/Check<span>.</span></Link>
        <span className="editorial-eyebrow">WEB INTELLIGENCE / WORKSPACE</span>
      </header>
      <DomainInfoProvider key={domain} domain={domain}><NetworkInventoryProvider domain={domain}>
      <DashboardNavigation activeTab={activeTab} locationState={state} />
      <main className="dashboard-content editorial-content">
        {!customWindow && <header className="editorial-domain">
          <div className="editorial-domain-bar">
            <span>{sectionName.toUpperCase()}</span>
            <div className="workspace-window-tools"><div className="editorial-window-decor" aria-hidden="true"><i /><i /><i /></div></div>
          </div>
          <div className="editorial-domain-body"><h1>{domain}</h1></div>
        </header>}
        <SiteWarning domain={domain} />
        <InvestigationBar domain={domain} tab={activeTab?.to} />
            <PersistentOutlet activeTab={activeTab?.to} />
      </main>
      </NetworkInventoryProvider></DomainInfoProvider>
    </div>
  )
}

export default function Dashboard() {
  const { domain } = useParams()
  const valid = isHostname(domain.toLowerCase().replace(/\.$/, ''))
  useLayoutEffect(() => { setAnalysisInvestigation(valid ? domain : null) }, [domain, valid])
  if (!valid) return <NotFound />
  return <InvestigationProvider><AnalysisStatusProvider key={domain}>
    <ReportRunProvider key={domain}><DashboardWorkspace domain={domain} /></ReportRunProvider>
  </AnalysisStatusProvider></InvestigationProvider>
}
