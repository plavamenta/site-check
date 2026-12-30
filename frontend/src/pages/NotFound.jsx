import { Link } from 'react-router'
import { useDocumentTitle } from '../hooks/useDocumentTitle'

export default function NotFound() {
  useDocumentTitle('Page not found')
  return (
    <div className="editorial-home">
      <header className="eh-topbar">
        <Link to="/" className="eh-wordmark">SITE / CHECK<span>.</span></Link>
        <span className="eh-eyebrow">WEB INTELLIGENCE TOOL</span>
      </header>
      <main className="eh-main">
        <section className="eh-window" aria-labelledby="not-found-title">
          <div className="eh-window-bar">
            <span>ERROR_404</span>
            <div className="eh-window-decor" aria-hidden="true"><i /><i /><i /></div>
          </div>
          <div className="eh-window-body">
            <h1 id="not-found-title" className="not-found-title">Page not found</h1>
            <p className="eh-hint">This address does not match any page in Site/Check.</p>
            <p className="eh-links"><Link to="/">Start a new analysis</Link><Link to="/sample">View a sample report</Link></p>
          </div>
        </section>
      </main>
      <footer className="eh-footer">
        <span>SITE/CHECK / WEB INTELLIGENCE</span>
        <span>LOOK CLOSER.</span>
      </footer>
    </div>
  )
}
