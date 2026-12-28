import { Link, NavLink, useOutlet, useParams, useLocation} from 'react-router'
import { useEffect, useState } from 'react'
import AnalysisStatusProvider from '../context/AnalysisStatusProvider'
import { useAllAnalysisStatuses } from '../hooks/useAnalysisStatus'
import { tabCoverage, summarizeChecks, STATUS_LABELS } from '../utils/analysisStatus'
import DomainInfoProvider from '../context/DomainInfoProvider'
import NetworkInventoryProvider from '../context/NetworkInventoryProvider'
import InvestigationProvider from '../context/InvestigationProvider'
import InvestigationBar from '../components/shared/InvestigationBar'

const tabs = [
  { to: 'general', label: 'Domain Intelligence' },
  { to: 'discovery', label: 'Infrastructure Discovery' },
  { to: 'network', label: 'Network Intelligence' },
  { to: 'reputation', label: 'Reputation' },
  { to: 'server-side', label: 'Server-Side Analysis' },
  { to: 'client-side', label: 'Client-Side Analysis' },
  {
    to: 'threat-hunting',
    label: 'Script Threat Hunting',
    child: true
  }
  
]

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

          {element}

        </div>

      ))}

    </>

  )
}

function StatusDot({ tab, checks }) {
  const coverage = tabCoverage(tab, checks[tab])
  const { status, observed, unchecked } = summarizeChecks(coverage)
  const description = STATUS_LABELS[status] + (status !== 'not_available' ? ' · ' + observed + '/' + coverage.length + ' observed · ' + unchecked + ' not checked' : '')
  return <span className={'sidebar-status sidebar-status-' + status} title={description}>
    <span className="dashboard-sr-only"> — {description}</span>
  </span>
}

function DashboardNavigation({ activeTab, locationState }) {
  const checks = useAllAnalysisStatuses()
  const [open, setOpen] = useState(false)
  return <aside className="sidebar editorial-sidebar" data-menu-open={open}>
    <p className="editorial-eyebrow desktop-navigation-label">ANALYSIS</p>
    <button className="editorial-mobile-menu" type="button" aria-expanded={open}
      aria-controls="editorial-navigation" onClick={() => setOpen(previous => !previous)}>
      <span><small>ANALYSIS SECTIONS</small><strong>{activeTab?.label || 'Domain Intelligence'}</strong></span>
      <span className="mobile-menu-right"><StatusDot tab={activeTab?.to || 'general'} checks={checks} />
        <span className="mobile-chevron" aria-hidden="true" /></span>
    </button>
    <div className="editorial-navigation" id="editorial-navigation">
      <nav aria-label="Analysis sections">
        {tabs.map(({ to, label, child }) => (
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
      <details className="sidebar-status-legend">
        <summary>Check status</summary>
        <ul>{[
          ['not_checked', 'Not checked'], ['checking', 'Running'],
          ['observed', 'Observed'], ['no_data', 'No data'],
          ['partial', 'Partial / rate limited'], ['error', 'Failed / unavailable'],
          ['not_available', 'Not implemented']
        ].map(([status, label]) => <li key={status}><span aria-hidden="true" className={'sidebar-status sidebar-status-' + status} />{label}</li>)}</ul>
        <p>Indicates analysis coverage, not site safety.</p>
      </details>
      <Link className="editorial-new" to="/">← New analysis</Link>
    </div>
  </aside>
}

function DashboardWorkspace({ domain }) {
  const { pathname, state } = useLocation()
  const activeTab = tabs.find(tab => pathname.split('/').filter(Boolean).at(-1) === tab.to)
  const sectionName = activeTab?.label || 'Domain Intelligence'
  useEffect(() => {
    document.title = 'Site/Check.'
  }, [])

  return (
    <div className="dashboard editorial-dashboard">
      <header className="editorial-topbar">
        <Link to="/" className="editorial-brand">Site/Check<span>.</span></Link>
        <span className="editorial-eyebrow">WEB INTELLIGENCE / WORKSPACE</span>
      </header>
      <DashboardNavigation activeTab={activeTab} locationState={state} />
      <main className="dashboard-content editorial-content">
        <header className="editorial-domain">
          <div className="editorial-domain-bar">
            <span>{sectionName.toUpperCase()}</span>
            <div className="editorial-window-decor" aria-hidden="true">
              <i /><i /><i />
            </div>
          </div>
          <div className="editorial-domain-body"><h1>{domain}</h1></div>
        </header>
        <DomainInfoProvider key={domain} domain={domain}>
          <NetworkInventoryProvider domain={domain}>
            <InvestigationBar domain={domain} tab={activeTab?.to} />
            <PersistentOutlet activeTab={activeTab?.to} />
          </NetworkInventoryProvider>
        </DomainInfoProvider>
      </main>
    </div>
  )
}

export default function Dashboard() {
  const { domain } = useParams()
  return <InvestigationProvider><AnalysisStatusProvider key={domain}>
    <DashboardWorkspace domain={domain} />
  </AnalysisStatusProvider></InvestigationProvider>
}
