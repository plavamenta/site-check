import { useState } from 'react'
import { useParams } from 'react-router'

import SecurityOverview from '../components/web-security/SecurityOverview'
import SecurityHeaders from '../components/web-security/SecurityHeaders'
import CookieSecurity from '../components/web-security/CookieSecurity'
import HTTPSRedirects from '../components/web-security/HTTPSRedirects'
import WebSecurityPanel from '../components/web-security/WebSecurityPanel'

import '../styles/editorial-web-security.css'

function WebSecurityDashboard({ domain }) {

  const [result, setResult] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)

  const [targetURL, setTargetURL] = useState(
    `https://${domain}/`
  )

  const [expandedPanels, setExpandedPanels] = useState({
  headers: false,
  cookies: false,
  redirects: false
})

  // ==================== TARGET URL VALIDATION ====================

  function validateTargetURL(value) {

    let parsed

    try {

      parsed = new URL(value.trim())

    } catch {

      throw new Error(
        'Enter a valid HTTP or HTTPS URL'
      )

    }

    if (!['http:', 'https:'].includes(parsed.protocol)) {

      throw new Error(
        'Only HTTP and HTTPS URLs are supported'
      )

    }

    if (parsed.hostname.toLowerCase() !== domain.toLowerCase()) {

      throw new Error(
        'The URL must belong to the selected hostname'
      )

    }

    if (
      parsed.username ||
      parsed.password ||
      parsed.search ||
      parsed.hash ||
      parsed.port
    ) {

      throw new Error(
        'Credentials, query parameters, fragments and non-standard ports are not supported in the initial URL'
      )

    }

    return parsed
  }

  // ==================== PANEL NAVIGATION ====================

function openPanel(panel) {

  setExpandedPanels(previous => ({
    ...previous,
    [panel]: true
  }))

  requestAnimationFrame(() => {

    document
      .getElementById(`web-panel-${panel}`)
      ?.scrollIntoView({
        behavior: 'smooth',
        block: 'start'
      })

  })

}

function togglePanel(panel) {

  setExpandedPanels(previous => ({
    ...previous,
    [panel]: !previous[panel]
  }))

}

  // ==================== SECURITY CHECK ====================

  async function checkSecurity(refresh = false) {

    if (loading) return

    setError(null)

    let target

    try {

      target = validateTargetURL(targetURL)

    } catch (err) {

      setError(err.message)
      return

    }

    setLoading(true)
    setResult(null)

    try {

      const params = new URLSearchParams()

      params.set(
        'path',
        target.pathname || '/'
      )

      if (refresh) {

        params.set('refresh', 'true')

      }

      const response = await fetch(
        '/api/web-security/headers/' +
        encodeURIComponent(domain) +
        '?' +
        params.toString()
      )

      const data = await response.json()

      if (!response.ok || data.error) {

        throw new Error(
          data.error ||
          (
            typeof data.detail === 'string'
              ? data.detail
              : 'Web security check failed'
          )
        )

      }

      setResult(data)

    } catch (err) {

      setError(err.message)

    } finally {

      setLoading(false)

    }
  }


  // ==================== WEB SECURITY DASHBOARD ====================

return (

  <div className="web-security-page">

    <h2>Server-Side Analysis</h2>

    {/* ==================== TARGET URL ==================== */}

    <section className="web-target-panel">

      <div className="web-target-bar">

        <span>TARGET_URL</span>

        <div className="web-target-indicators">
          <span />
          <span />
          <span />
        </div>

      </div>

      <div className="web-target-content">

        <h3>Which URL are we investigating?</h3>

        <form
          className="web-target-actions"
          onSubmit={e => {
            e.preventDefault()
            checkSecurity()
          }}
        >

          <input
            type="url"
            aria-label="Target URL"
            value={targetURL}
            placeholder="Enter a URL..."
            disabled={loading}
            onChange={e => setTargetURL(e.target.value)}
          />

          <button
            type="submit"
            disabled={loading || !targetURL.trim()}
          >
            {loading ? 'CHECKING…' : 'CHECK'}
          </button>

          <button
            type="button"
            className="web-refresh"
            title="Refresh analysis"
            aria-label="Refresh analysis"
            disabled={loading || !targetURL.trim()}
            onClick={() => checkSecurity(true)}
          >
            ↻
          </button>

        </form>

        <p className="data-source">
          Enter a URL belonging to the selected hostname.
        </p>

        <p className="web-scope-notice">
                This section focuses on server-side HTTP responses.
                JavaScript-generated cookies, client-side redirects
                and other dynamic browser behavior will be covered
                under Client-Side Analysis.
        </p>

        {error && (
          <p className="error">{error}</p>
        )}

      </div>

    </section>

    {/* ==================== SECURITY OVERVIEW ==================== */}

    <WebSecurityPanel
      title="Security Overview"
      accent="overview"
      defaultExpanded={true}
    >
      <SecurityOverview
        result={result}
        loading={loading}
        onOpen={openPanel}
      />
    </WebSecurityPanel>

    {/* ==================== SECURITY HEADERS ==================== */}

    <WebSecurityPanel
      title="HTTP Security Headers"
      accent="headers"
      expanded={expandedPanels.headers}
      onToggle={() => togglePanel('headers')}
    >
      <SecurityHeaders
        headers={result?.security_headers}
        summary={result?.summary}
        loading={loading}
      />
    </WebSecurityPanel>

    {/* ==================== COOKIE SECURITY ==================== */}

    <WebSecurityPanel
      title="Cookie Security"
      accent="cookies"
      expanded={expandedPanels.cookies}
      onToggle={() => togglePanel('cookies')}
    >
      <CookieSecurity
        key={`cookies-${result?.checked_at || domain}`}
        report={result?.cookie_security}
        loading={loading}
      />
    </WebSecurityPanel>

    {/* ==================== HTTPS & REDIRECTS ==================== */}

    <WebSecurityPanel
      title="HTTPS & Server-Side Redirects"
      accent="redirects"
      expanded={expandedPanels.redirects}
      onToggle={() => togglePanel('redirects')}
    >
      <HTTPSRedirects
        key={`redirects-${domain}`}
        report={result?.https_redirects}
        loading={loading}
      />
    </WebSecurityPanel>

  </div>

)
}

export default function WebSecurity() {

  const { domain } = useParams()

  return (

    <WebSecurityDashboard
      key={domain}
      domain={domain}
    />

  )
}