import { Link, NavLink, Outlet, useParams, useLocation} from 'react-router'
import './editorial-dashboard.css'

const tabs = [
  { to: 'general', label: 'Domain Intelligence' },
  { to: 'discovery', label: 'Infrastructure Discovery' },
  { to: 'reputation', label: 'Reputation' },
  { to: 'javascript', label: 'JavaScript' }
]

function Dashboard() {
  const { domain } = useParams()
  const { pathname } = useLocation()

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
          {tabs.map(({ to, label }) => (
           <NavLink key={to} to={to}>
             <span>{label}</span>
          </NavLink>
        ))}
        </nav>
        <Link className="editorial-new" to="/">← New analysis</Link>
      </aside>

      <main className="dashboard-content editorial-content">
        <header className="editorial-domain">
          <div>
            <p className="editorial-eyebrow">TARGET / {sectionName.toUpperCase()}</p>
            <h1>{domain}</h1>
          </div>
          <span className="editorial-motif" aria-hidden="true">✳</span>
        </header>
        <Outlet />
      </main>
    </div>
  )
}

export default Dashboard