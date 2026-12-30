import { useAnalysisError } from '../../hooks/useAnalysisError'
import { useCheckAllStep } from '../../hooks/useCheckAll'
import { useAnalysisCheck } from '../../hooks/useAnalysisStatus'
import APIOutcomeNotice from '../shared/APIOutcomeNotice'
import { useEffect, useRef, useState } from 'react'
import { useReportHydration } from '../../hooks/useReportTransfer'
import { apiRequest } from '../../api/client'
import ErrorNotice from '../shared/ErrorNotice'

const protocolLabels = {
  advertised: 'Advertised',
  not_advertised: 'Not advertised',
  unknown: 'Unknown / malformed'
}
const hstsLabels = {
  observed: 'Observed',
  disabled: 'Disabled (max-age=0)',
  not_observed: 'Not observed',
  not_applicable: 'Not applicable over HTTP',
  invalid: 'Invalid / ambiguous'
}
const preloadLabels = {
  preloaded: 'Preloaded',
  pending: 'Pending inclusion',
  unknown: 'No entry reported',
  removed: 'Removed',
  'pending-removal': 'Pending removal',
  unavailable: 'Unavailable'
}

function ResponseContext({ result }) {
  return (
    <>
      <p className="data-source">
        Response: {result.url} · HTTP {result.http_status ?? 'Unknown'}
      </p>
      {result.status !== 'ok' && (
        <p className="web-review">
          Partial analysis: these observations describe the sampled response, not necessarily the normal page.
          {result.analysis_warning && <> {result.analysis_warning}</>}
        </p>
      )}
    </>
  )
}

function EmptyResponse({ loading }) {
  return <p className="pending">{loading
    ? 'Retrieving response…'
    : 'No response evidence. Run the target URL check above.'}</p>
}

export function InformationDisclosure({ result, loading }) {
  const data = result?.response_insights?.information_disclosure
  const headers = [
    ...new Set(data?.headers.map(item => item.header) || [])
  ]

  return (
    <>
      <p className="panel-description">
        Software and version information disclosed through HTTP response headers.
      </p>

      {!data ? (
        <EmptyResponse loading={loading} />
      ) : (
        <>
          <ResponseContext result={result} />

          {headers.length ? (
            <div className="sitecheck-compact-table">
              <table className="sitecheck-response-table">
                <thead>
                  <tr>
                    <th>Header</th>
                    <th>Technology</th>
                    <th>Version</th>
                    <th>Finding</th>
                    <th>Evidence</th>
                  </tr>
                </thead>

                <tbody>
                  {headers.map(header => {
                    const observations = data.headers.filter(
                      item => item.header === header
                    )

                    const technologies = data.technologies.filter(
                      item => item.header === header
                    )

                    const disclosed = observations.some(
                      item => item.version_disclosed
                    )

                    return (
                      <tr key={header}>
                        <td>{header}</td>

                        <td>
                          {technologies.length
                            ? technologies.map((item, index) => (
                                <div key={index}>{item.product}</div>
                              ))
                            : 'Not identified'}
                        </td>

                        <td>
                          {technologies.length
                            ? technologies.map((item, index) => (
                                <div key={index}>
                                  {item.version || 'Not disclosed'}
                                </div>
                              ))
                            : '—'}
                        </td>

                        <td className={disclosed ? 'web-review' : 'web-unknown'}>
                          {disclosed ? 'Version disclosed' : 'Banner observed'}
                        </td>

                        <td>
                          <details>
                            <summary>View header</summary>
                            {observations.map((item, index) => (
                              <div key={index} className="web-header-value">
                                {item.value}
                              </div>
                            ))}
                          </details>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="pending">
              No supported banner headers observed.
            </p>
          )}

          <p className="data-source">
            Headers can be omitted, modified or supplied by intermediaries.
            A disclosed version is not proof of a vulnerability.
          </p>
        </>
      )}
    </>
  )
}

export function ProtocolAndHSTS({ domain, result, loading, onReport }) {
  const [preload, setPreload] = useState(null)
  const [pending, setPending] = useState(false)
  const [error, setError, failure] = useAnalysisError()
  useReportHydration(['/api/server-side/hsts-preload/' + encodeURIComponent(domain)], ([data]) => { if (data) { setPreload(data); setError(null) } }, pending)
  useCheckAllStep('preload', () => checkPreload(), { retry: () => checkPreload(true), busy: pending })
  useAnalysisCheck('server-side', 'preload', preload, { loading: pending, error, failure })
  const requestRef = useRef(null)
  useEffect(() => () => requestRef.current?.abort(), [])

  async function checkPreload(refresh = false) {
    if (requestRef.current) return
    const controller = new AbortController()
    requestRef.current = controller
    setPending(true)
    setError(null)
    try {
      const data = await apiRequest(
        `/api/server-side/hsts-preload/${encodeURIComponent(domain)}${refresh ? '?refresh=true' : ''}`,
        { signal: controller.signal, keepReport: true, errorMessage: 'HSTS preload status check failed' }
      )
      if (!controller.signal.aborted) {
        if (data?.domain !== domain.toLowerCase().replace(/\.$/, '') ||
            !Object.hasOwn(preloadLabels, data.status)) {
          throw new Error('Unexpected preload status result')
        }
        setPreload(data)
        onReport?.(data)
      }
    } catch (err) {
      if (!controller.signal.aborted) setError(err)
    } finally {
      if (requestRef.current === controller) requestRef.current = null
      if (!controller.signal.aborted) setPending(false)
    }
  }

  const protocols = result?.response_insights?.http_protocols
  const hsts = result?.response_insights?.hsts

  return (
    <>
      <p className="panel-description">
        Alternative HTTP protocol advertisements and HSTS directives observed in the sampled response.
      </p>
      {!protocols || !hsts ? <EmptyResponse loading={loading} /> : (
        <>
          <ResponseContext result={result} />
          <div className="sitecheck-compact-table">
            <table className="sitecheck-response-table">
              <thead><tr><th>HTTP protocol</th><th>Observation</th></tr></thead>
              <tbody>
                <tr><td>HTTP/2 (h2)</td><td>{protocolLabels[protocols.http2]}</td></tr>
                <tr><td>HTTP/3 (h3)</td><td>{protocolLabels[protocols.http3]}</td></tr>
                <tr><td>HTTP/3 draft identifiers</td><td>{protocols.draft_http3.join(', ') || 'Not observed'}</td></tr>
                <tr><td>Alt-Svc</td><td className="web-header-value">{protocols.raw.join(' · ') || 'Not observed'}</td></tr>
              </tbody>
            </table>
          </div>
          <p className="data-source">
            Alt-Svc advertises alternatives; absence does not mean a protocol is unsupported.
            No HTTP/2 or QUIC connection is negotiated by this analysis.
          </p>
          <h3>Strict-Transport-Security</h3>
          <div className="sitecheck-compact-table">
            <table className="sitecheck-response-table">
              <thead><tr><th>Directive</th><th>Observation</th></tr></thead>
              <tbody>
                <tr><td>HSTS</td><td>{hstsLabels[hsts.status]}</td></tr>
                <tr><td>Max age (seconds)</td><td>{hsts.max_age ?? '—'}</td></tr>
                <tr><td>includeSubDomains</td><td>{hsts.max_age === null ? '—' : hsts.include_subdomains ? 'Present' : 'Not present'}</td></tr>
                <tr><td>preload directive</td><td>{hsts.max_age === null ? '—' : hsts.preload_directive ? 'Present' : 'Not present'}</td></tr>
                <tr><td>Preload header requirements</td><td>{hsts.header_requirements_met === null ? 'Not assessed' : hsts.header_requirements_met ? 'Observed directives match' : 'Not met'}</td></tr>
              </tbody>
            </table>
          </div>
          <p className="data-source">
            Header requirements alone do not establish eligibility or preload-list inclusion.
          </p>
        </>
      )}

      <h3>Chromium preload list</h3>
      <p className="panel-description">
        Check list status for {domain} using the public hstspreload.org status API.
        This sends only the selected hostname to the service.
      </p>
      <div className="web-actions">
        <button className="web-check-button" type="button" disabled={pending}
          onClick={() => checkPreload()}>{pending ? 'Checking…' : 'Check preload status'}</button>
        <button className="web-refresh" type="button" disabled={pending || !preload}
          title="Refresh preload status" aria-label="Refresh preload status"
          onClick={() => checkPreload(true)}>↻</button>
      </div>
      {error && <ErrorNotice message={error} />}
      <APIOutcomeNotice report={preload} />
      {preload && (
        <>
          <p className={preload.status === 'preloaded' ? 'web-present' : 'web-unknown'}>
            {preloadLabels[preload.status]}
            {preload.preloaded_domain && <> · Entry: {preload.preloaded_domain}</>}
          </p>
          {preload.error && <ErrorNotice message={preload.error} />}
          <p className="data-source">
            Source: {preload.source} · Checked: {new Date(preload.checked_at).toLocaleString()}
          </p>
        </>
      )}
      <p className="data-source">This is a status lookup only; domains are not submitted or removed.</p>
    </>
  )
}
