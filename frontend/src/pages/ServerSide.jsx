import { useState } from 'react'
import { useParams } from 'react-router'
import APIOutcomeNotice from '../components/shared/APIOutcomeNotice'

import { useServerSecurity } from '../hooks/useServerSecurity'
import SecurityTarget from '../components/server-side/SecurityTarget'
import SecurityOverview from '../components/server-side/SecurityOverview'
import SecurityHeaders from '../components/server-side/SecurityHeaders'
import BlockedResponseHeaders from '../components/server-side/BlockedResponseHeaders'
import CookieSecurity from '../components/server-side/CookieSecurity'
import HTTPSRedirects from '../components/server-side/HTTPSRedirects'
import ServerSidePanel from '../components/server-side/ServerSidePanel'

import CORSAnalysis from '../components/server-side/CORSAnalysis'
import CORSPreflight from '../components/server-side/CORSPreflight'
import ResponsePolicies from '../components/server-side/ResponsePolicies'
import { InformationDisclosure, ProtocolAndHSTS } from '../components/server-side/ResponseInsights'
import '../styles/editorial-server-side.css'
import '../styles/editorial-response-insights.css'
import '../styles/editorial-final-analysis.css'
import { PublicDocuments, TLSCapabilities } from '../components/server-side/AdditionalChecks'
import { validateTargetURL } from '../hooks/useServerSecurity'

function ServerSideDashboard({ domain }) {
  const {
    result,
    loading,
    error,
    targetURL,
    setTargetURL,
    checkSecurity
  } = useServerSecurity(domain)

  const [supplemental, setSupplemental] = useState({})
  function updateReport(key, data) {
    setSupplemental(previous => ({ ...previous, [key]: data }))
  }

  function changeTarget(value) {
    setTargetURL(value)
    setSupplemental(previous => ({ ...previous, cors: null, preflight: null }))
  }

  let selected = null
  try { selected = validateTargetURL(targetURL, domain) } catch { /* Invalid input */ }
  const currentResult = selected && result?.requested_path === (selected.pathname || '/') &&
    result?.requested_scheme === selected.protocol.slice(0, -1) ? result : null

  const [expandedPanels, setExpandedPanels] = useState({
    headers: false,
    cookies: false,
    redirects: false,
    cors: false, policies: false, information: false, protocols: false, documents: false, tls: false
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
      <SecurityTarget
        targetURL={targetURL}
        onTargetChange={changeTarget}
        loading={loading}
        error={error}
        onCheck={checkSecurity}
      />

      <APIOutcomeNotice report={currentResult} />

      {currentResult?.blocked_response_headers && (
        <ServerSidePanel key={currentResult.checked_at} title="Observed HTTP 403 Response Headers"
          accent="blocked-headers" defaultExpanded={true}>
          <BlockedResponseHeaders report={currentResult.blocked_response_headers} />
        </ServerSidePanel>
      )}

      <ServerSidePanel
        title="Security Overview"
        accent="overview"
        defaultExpanded={true}
      >
        <SecurityOverview
          domain={domain}
          supplemental={supplemental}
          result={currentResult}
          loading={loading}
          onOpen={openPanel}
        />
      </ServerSidePanel>

      <ServerSidePanel title="Information Disclosure & Technology Detection" accent="information" expanded={expandedPanels.information} onToggle={() => togglePanel('information')}>
        <InformationDisclosure result={currentResult} loading={loading} />
      </ServerSidePanel>

      <ServerSidePanel
        title="Cookie Security"
        accent="cookies"
        expanded={expandedPanels.cookies}
        onToggle={() => togglePanel('cookies')}
      >
        <CookieSecurity
          key={`cookies-${currentResult?.checked_at || domain}`}
          report={currentResult?.cookie_security}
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
          headers={currentResult?.security_headers}
          summary={currentResult?.summary}
          loading={loading}
        />
      </ServerSidePanel>

      <ServerSidePanel title="Cache-Control & Cross-Origin Policies" accent="policies"
        expanded={expandedPanels.policies} onToggle={() => togglePanel('policies')}>
        <ResponsePolicies report={currentResult?.response_policies} loading={loading} />
      </ServerSidePanel>

      <ServerSidePanel
        title="HTTPS & Server-Side Redirects"
        accent="redirects"
        expanded={expandedPanels.redirects}
        onToggle={() => togglePanel('redirects')}
      >
        <HTTPSRedirects
          key={`redirects-${domain}`}
          report={currentResult?.https_redirects}
          loading={loading}
        />
      </ServerSidePanel>
      <ServerSidePanel title="CORS Configuration" accent="cors" expanded={expandedPanels.cors} onToggle={() => togglePanel('cors')}>
        <CORSAnalysis key={`${domain}-${targetURL}`} domain={domain} targetURL={targetURL} onReport={data => updateReport('cors', data)} />
        <CORSPreflight key={`preflight-${domain}-${targetURL}`} domain={domain} targetURL={targetURL}
          report={supplemental.preflight} onReport={data => updateReport('preflight', data)} />
      </ServerSidePanel>

      <ServerSidePanel title="HTTP Protocols & HSTS Preload" accent="protocols" expanded={expandedPanels.protocols} onToggle={() => togglePanel('protocols')}>
        <ProtocolAndHSTS domain={domain} result={currentResult} loading={loading} onReport={data => updateReport('preload', data)} />
      </ServerSidePanel>
      <ServerSidePanel title="Public Web Documents" accent="documents"
        expanded={expandedPanels.documents} onToggle={() => togglePanel('documents')}>
        <PublicDocuments domain={domain} report={supplemental.documents}
          onReport={data => updateReport('documents', data)} />
      </ServerSidePanel>
      <ServerSidePanel title="TLS Versions & Cipher Suites" accent="tls"
        expanded={expandedPanels.tls} onToggle={() => togglePanel('tls')}>
        <TLSCapabilities domain={domain} report={supplemental.tls}
          onReport={data => updateReport('tls', data)} />
      </ServerSidePanel>
    </div>
  )
}

export default function ServerSide() {
  const { domain } = useParams()

  return <ServerSideDashboard key={domain} domain={domain} />
}
