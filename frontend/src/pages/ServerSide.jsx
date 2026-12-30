import CheckAllProvider from '../context/CheckAllProvider'
import { useCheckAll, useCheckAllStep } from '../hooks/useCheckAll'
import { useWebSectionCheck } from '../hooks/useAnalysisStatus'
import { useState } from 'react'
import { useParams } from 'react-router'
import APIOutcomeNotice from '../components/shared/APIOutcomeNotice'

import { useReportHydration } from '../hooks/useReportTransfer'
import { targetRequest } from '../utils/reportTransfer'
import { useServerSecurity } from '../hooks/useServerSecurity'
import SecurityTarget from '../components/server-side/SecurityTarget'
import SecurityOverview from '../components/server-side/SecurityOverview'
import SecurityHeaders from '../components/server-side/SecurityHeaders'
import BlockedResponseHeaders from '../components/server-side/BlockedResponseHeaders'
import CookieSecurity from '../components/server-side/CookieSecurity'
import HTTPSRedirects from '../components/server-side/HTTPSRedirects'
import ServerSidePanel from '../components/server-side/ServerSidePanel'

import CORSAnalysis from '../components/server-side/CORSAnalysis'
import CORSComparison from '../components/server-side/CORSComparison'
import CSPResourceCorrelation from '../components/server-side/CSPResourceCorrelation'
import CORSPreflight from '../components/server-side/CORSPreflight'
import ResponsePolicies from '../components/server-side/ResponsePolicies'
import { InformationDisclosure, ProtocolAndHSTS } from '../components/server-side/ResponseInsights'
import { PublicDocuments, TLSCapabilities } from '../components/server-side/AdditionalChecks'
import { validateTargetURL } from '../hooks/useServerSecurity'
import { cookieOutcome } from '../utils/cookieOutcome'

function ServerSideDashboard({ domain }) {
  const {
    result,
    loading,
    error,
    failure,
    targetURL,
    setTargetURL,
    checkSecurity
  } = useServerSecurity(domain)

  const batch = useCheckAll()
  useCheckAllStep('headers', () => checkSecurity(), { retry: () => checkSecurity(true), busy: loading })
  const [supplemental, setSupplemental] = useState({})
  useReportHydration([
    targetRequest('/api/server-side/cors/', domain, targetURL),
    targetRequest('/api/server-side/cors-preflight/', domain, targetURL),
    '/api/server-side/hsts-preload/' + encodeURIComponent(domain),
    '/api/server-side/public-documents/' + encodeURIComponent(domain),
    '/api/server-side/tls-capabilities/' + encodeURIComponent(domain)
  ], ([cors, preflight, preload, documents, tls]) => {
    setSupplemental(previous => ({ ...previous, ...(cors ? { cors } : {}), ...(preflight ? { preflight } : {}),
      ...(preload ? { preload } : {}), ...(Array.isArray(documents?.documents) ? { documents } : {}),
      ...(Array.isArray(tls?.versions) ? { tls } : {}) }))
  }, loading)
  function updateReport(key, data) {
    setSupplemental(previous => ({ ...previous, [key]: data }))
  }

  function changeTarget(value) {
    batch?.resetSummary()
    setTargetURL(value)
    setSupplemental(previous => ({ ...previous, cors: null, preflight: null }))
  }

  let selected = null
  try { selected = validateTargetURL(targetURL, domain) } catch { /* Invalid input */ }
  const currentURL = selected ? selected.origin + (selected.pathname || '/') : null
  const currentSupplemental = { ...supplemental,
    cors: supplemental.cors?.target === currentURL ? supplemental.cors : null,
    preflight: supplemental.preflight?.target === currentURL ? supplemental.preflight : null }
  const currentResult = selected && result?.requested_path === (selected.pathname || '/') &&
    result?.requested_scheme === selected.protocol.slice(0, -1) ? result : null

  useWebSectionCheck('server-side', 'headers', currentResult, { loading, error, failure, target: currentURL })
  useWebSectionCheck('server-side', 'redirects', currentResult, { loading, error, failure, target: currentURL })
  useWebSectionCheck('server-side', 'policies', currentResult, { loading, error, failure, target: currentURL })
  useWebSectionCheck('server-side', 'information', currentResult, { loading, error, failure, target: currentURL })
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
      <SecurityTarget domain={domain} tab="server-side"
        targetURL={targetURL}
        onTargetChange={changeTarget}
        loading={loading || batch?.running}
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
        title="Server-Side Security Overview"
        accent="overview"
        defaultExpanded={true}
      >
        <SecurityOverview
          domain={domain}
          supplemental={currentSupplemental}
          result={currentResult}
          loading={loading}
          onOpen={openPanel}
          checkDisabled={!selected}
        />
      </ServerSidePanel>

      <ServerSidePanel title="Information Disclosure & Technology Detection" accent="information" expanded={expandedPanels.information} onToggle={() => togglePanel('information')}>
        <InformationDisclosure result={currentResult} loading={loading} />
      </ServerSidePanel>

      <ServerSidePanel
        title="Cookie Security"
        accent="cookies"
        outcome={cookieOutcome(currentResult?.cookie_security)}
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
        <CSPResourceCorrelation domain={domain} result={currentResult} targetURL={targetURL} />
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
          report={currentSupplemental.preflight} onReport={data => updateReport('preflight', data)} />
        <CORSComparison key={'comparison-' + domain + targetURL} domain={domain} targetURL={targetURL} />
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

  return <CheckAllProvider key={domain} tab="server-side"><ServerSideDashboard domain={domain} /></CheckAllProvider>
}
