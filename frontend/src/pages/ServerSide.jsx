import { useState } from 'react'
import { useParams } from 'react-router'

import { useServerSecurity } from '../hooks/useServerSecurity'
import SecurityTarget from '../components/server-side/SecurityTarget'
import SecurityOverview from '../components/server-side/SecurityOverview'
import SecurityHeaders from '../components/server-side/SecurityHeaders'
import CookieSecurity from '../components/server-side/CookieSecurity'
import HTTPSRedirects from '../components/server-side/HTTPSRedirects'
import ServerSidePanel from '../components/server-side/ServerSidePanel'

import CORSAnalysis from '../components/server-side/CORSAnalysis'
import { InformationDisclosure, ProtocolAndHSTS } from '../components/server-side/ResponseInsights'
import '../styles/editorial-server-side.css'
import '../styles/editorial-response-insights.css'

function ServerSideDashboard({ domain }) {
  const {
    result,
    loading,
    error,
    targetURL,
    setTargetURL,
    checkSecurity
  } = useServerSecurity(domain)

  const [expandedPanels, setExpandedPanels] = useState({
    headers: false,
    cookies: false,
    redirects: false
  })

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

  return (
    <div className="web-security-page">
      <h2>Server-Side Analysis</h2>

      <SecurityTarget
        targetURL={targetURL}
        onTargetChange={setTargetURL}
        loading={loading}
        error={error}
        onCheck={checkSecurity}
      />

      <ServerSidePanel
        title="Security Overview"
        accent="overview"
        defaultExpanded={true}
      >
        <SecurityOverview
          result={result}
          loading={loading}
          onOpen={openPanel}
        />
      </ServerSidePanel>

      <ServerSidePanel title="Information Disclosure & Technology Detection" accent="information">
         <InformationDisclosure result={result} loading={loading} />
      </ServerSidePanel>

      <ServerSidePanel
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
      </ServerSidePanel>
      
      <ServerSidePanel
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
      </ServerSidePanel>


      <ServerSidePanel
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
      </ServerSidePanel>
      <ServerSidePanel title="CORS Configuration" accent="cors">
        <CORSAnalysis key={`${domain}-${targetURL}`} domain={domain} targetURL={targetURL} />
      </ServerSidePanel>


      <ServerSidePanel title="HTTP Protocols & HSTS Preload" accent="protocols">
        <ProtocolAndHSTS domain={domain} result={result} loading={loading} />
      </ServerSidePanel>
    </div>
  )
}

export default function ServerSide() {
  const { domain } = useParams()

  return <ServerSideDashboard key={domain} domain={domain} />
}
