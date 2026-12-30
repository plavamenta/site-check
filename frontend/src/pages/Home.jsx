import { setCollectedInvestigation } from '../utils/collectedEvidence'
import { clearReportRequests } from '../utils/reportRequestCache'
import { useState } from 'react'
import { Link, useNavigate } from 'react-router'
import { parseAnalysisTarget, omittedURLNotice } from '../utils/analysisTarget'
import { clearInventorySession } from '../utils/inventorySession'

function Home() {
  const [url, setUrl] = useState('')
  const [error, setError] = useState('')
  const navigate = useNavigate()
  let normalizationNotice = ''
  try { normalizationNotice = omittedURLNotice(parseAnalysisTarget(url)) } catch { /* validation happens on submit */ }

  function handleSubmit(event) {
    event.preventDefault()
    setError('')

    const value = url.trim()

    if (!value) {
      setError('Please enter a domain or URL.')
      return
    }

    try {
      const { hostname, targetURL, omittedQuery, omittedFragment } = parseAnalysisTarget(value)
      clearInventorySession()
      clearReportRequests()
      setCollectedInvestigation(null)
      navigate('/scan/' + encodeURIComponent(hostname) + '/summary', {
        state: { initialTargetURL: targetURL, omittedQuery, omittedFragment }
      })
    } catch (err) {
      setError(err.message)
    }
  }

  return (
    <div className="editorial-home">
      <header className="eh-topbar">
        <span className="eh-wordmark">SITE / CHECK<span>.</span></span>
        <span className="eh-eyebrow">WEB INTELLIGENCE TOOL</span>
      </header>

      <main className="eh-main">
        <section className="eh-hero" aria-labelledby="eh-title">
          <svg className="eh-spark" viewBox="0 0 70 70" aria-hidden="true">
            <path d="M35 3L42 28L67 35L42 42L35 67L28 42L3 35L28 28Z" />
          </svg>
          <svg className="eh-flower" viewBox="0 0 96 96" aria-hidden="true">
            {[0, 45, 90, 135].map(angle => (
              <ellipse key={angle} cx="48" cy="48" rx="8" ry="43" transform={'rotate(' + angle + ' 48 48)'} />
            ))}
          </svg>
          <h1 id="eh-title">Site/Check<span>.</span></h1>
          <p className="eh-tagline">LOOK BEYOND THE URL.</p>
          <p className="eh-description">Explore a website's infrastructure, reputation and security.</p>
        </section>

        <section className="eh-window" aria-labelledby="eh-search-title">
          <div className="eh-window-bar">
            <span>NEW_ANALYSIS</span>
            <div className="eh-window-decor" aria-hidden="true"><i /><i /><i /></div>
          </div>
          <div className="eh-window-body">
            <h2 id="eh-search-title">What are we investigating today?</h2>
            <form className="eh-search" onSubmit={handleSubmit}>
              <label className="eh-sr-only" htmlFor="eh-url">Domain or URL</label>
              <input
                id="eh-url"
                type="text"
                value={url}
                onChange={event => { setUrl(event.target.value); setError('') }}
                placeholder="Enter a domain or URL..."
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                aria-invalid={Boolean(error)}
                aria-describedby="eh-hint"
              />
              <button type="submit">CHECK</button>
            </form>
            <p id="eh-hint" className={error ? 'eh-error' : 'eh-hint'} aria-live="polite">
              {error || 'e.g. example.com '}
            </p>
            {normalizationNotice && <p className="eh-hint" role="status">{normalizationNotice}</p>}
            <p className="eh-scope-note">
              Lookups may send the target to external intelligence providers; some checks contact the target directly. 
            </p>
            <p className="eh-links"><Link to="/sample">View a sample report</Link><span className="eh-hint">Recorded data, nothing is sent.</span></p>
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

export default Home
