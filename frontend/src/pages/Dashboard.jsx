import { Link, NavLink, useOutlet, useParams, useLocation} from 'react-router'
import '../styles/editorial-dashboard.css'
import { useState } from 'react'
import DomainInfoProvider from '../context/DomainInfoProvider'
import NetworkInventoryProvider from '../context/NetworkInventoryProvider'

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

function Dashboard() {
  const { domain } = useParams()
  const { pathname, state } = useLocation()

  const activeTab = tabs.find(tab =>
    pathname.split('/').filter(Boolean).at(-1) === tab.to
  )

const sectionName =
  activeTab?.label || 'Domain Intelligence'

  return (
    <div className="dashboard editorial-dashboard">
      <header className="editorial-topbar">
        <Link to="/" className="editorial-brand">SiteCheck<span>.</span></Link>
        <span className="editorial-eyebrow">WEB INTELLIGENCE / WORKSPACE</span>
      </header>

      <aside className="sidebar editorial-sidebar">
        <p className="editorial-eyebrow">ANALYSIS </p>
        <nav aria-label="Analysis sections">
          {tabs.map(({ to, label, child }) => (
            <NavLink
              key={to}
              to={to}
              state={state}
              className={child ? 'editorial-subtab' : undefined}
            >
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>
        <Link className="editorial-new" to="/">← New analysis</Link>
      </aside>

      <main className="dashboard-content editorial-content">
        <header className="editorial-domain">
          <div className="editorial-domain-bar">
            <span>{sectionName.toUpperCase()}</span>

              <div className="editorial-window-decor" aria-hidden="true">
                <i />
                <i />
                <i />
              </div>
          </div>

          <div className="editorial-domain-body">
            <h1>{domain}</h1>
          </div>
        </header>
        <DomainInfoProvider key={domain} domain={domain}>
          <NetworkInventoryProvider domain={domain}>
            <PersistentOutlet activeTab={activeTab?.to} />
          </NetworkInventoryProvider>
        </DomainInfoProvider>
      </main>
    </div>
  )
}

export default Dashboard