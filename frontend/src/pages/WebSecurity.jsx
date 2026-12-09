import { useState } from 'react'
import { useParams } from 'react-router'

import SecurityOverview from '../components/web-security/SecurityOverview'
import SecurityHeaders from '../components/web-security/SecurityHeaders'
import CookieSecurity from '../components/web-security/CookieSecurity'
import HTTPSRedirects from '../components/web-security/HTTPSRedirects'

import '../styles/editorial-web-security.css'

function WebSecurityDashboard({ domain }) {

  const [result, setResult] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)

  const [targetURL, setTargetURL] = useState(
    `https://${domain}/`
  )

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

      <h2>Web Security</h2>

      {/* SECURITY OVERVIEW */}

      <SecurityOverview
        result={result}
        loading={loading}
        error={error}
        targetURL={targetURL}
        onURLChange={setTargetURL}
        onCheck={() => checkSecurity()}
        onRefresh={() => checkSecurity(true)}
      />

      {/* HTTP SECURITY HEADERS */}

      <SecurityHeaders
        headers={result?.security_headers}
        loading={loading}
      />

      {/* COOKIE SECURITY */}

      <CookieSecurity
        key={`cookies-${result?.checked_at || domain}`}
        report={result?.cookie_security}
        loading={loading}
      />

      {/* HTTPS & SERVER-SIDE REDIRECTS */}

      <HTTPSRedirects
        key={`redirects-${domain}`}
        report={result?.https_redirects}
        loading={loading}
      />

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