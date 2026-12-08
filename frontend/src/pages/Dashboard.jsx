
import { NavLink, Link, Outlet, useParams } from 'react-router'

function Dashboard() {
  const { domain } = useParams()

  return (
    <div className="dashboard">

      <aside className="sidebar">
        <Link to="/" className="brand">
          SiteCheck
        </Link>

        <p className="menu-label">ANALYSIS</p>

        <nav>
          <NavLink to="general">
            General Information
          </NavLink>

          <NavLink to="discovery">
            Infrastructure Discovery
          </NavLink>

          <NavLink to="reputation">
            Reputation
          </NavLink>

          <NavLink to="javascript">
            JavaScript
          </NavLink>
        </nav>
      </aside>

      <main className="dashboard-content">
        <header>
          <p className="menu-label">TARGET DOMAIN</p>
          <h1>{domain}</h1>
        </header>

        <Outlet />
      </main>

    </div>
  )
}

export default Dashboard
