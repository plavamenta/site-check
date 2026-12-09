import { useState } from 'react'
import { useParams } from 'react-router'

import SecurityOverview from '../components/web-security/SecurityOverview'
import SecurityHeaders from '../components/web-security/SecurityHeaders'
import CookieSecurity from '../components/web-security/CookieSecurity'

import '../styles/editorial-web-security.css'

function WebSecurityDashboard({ domain }) {

  const [result, setResult] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)

// ==================== SECURITY CHECK ====================

async function checkSecurity(refresh = false) {

  if (loading) return

  setLoading(true)
  setError(null)
  setResult(null)

  try {

    const response = await fetch(
      '/api/web-security/headers/' +
      encodeURIComponent(domain) +
      (refresh ? '?refresh=true' : '')
    )

    const data = await response.json()

    if (!response.ok || data.error) {

      throw new Error(
        data.error ||
        data.detail ||
        'Web security check failed'
      )

    }

    setResult(data)

  } catch (err) {

    setError(err.message)

  } finally {

    setLoading(false)

  }
}



  return (

    <div className="web-security-page">

      <h2>Web Security</h2>

      {/* SECURITY OVERVIEW */}

      <SecurityOverview
        result={result}
        loading={loading}
        error={error}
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
        key={result?.checked_at || domain}
        report={result?.cookie_security}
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