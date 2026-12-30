import { useAnalysisError } from '../../hooks/useAnalysisError'
import { useCheckAllStep } from '../../hooks/useCheckAll'
import { useAnalysisCheck } from '../../hooks/useAnalysisStatus'
import APIOutcomeNotice from '../shared/APIOutcomeNotice'
import { useEffect, useRef, useState } from 'react'
import { useReportHydration } from '../../hooks/useReportTransfer'
import { targetRequest } from '../../utils/reportTransfer'
import { apiRequest } from '../../api/client'
import { validateTargetURL } from '../../hooks/useServerSecurity'
import ErrorNotice from '../shared/ErrorNotice'

const policies = {
  not_observed: 'Not observed',
  reflected: 'Matches test origin',
  wildcard: 'Wildcard',
  invalid: 'Invalid / ambiguous',
  different: 'Different value',
  null: 'Null origin'
}

function HeaderValues({ values }) {
  return values?.length
    ? <span className="web-cors-value">{values.join(' · ')}</span>
    : '—'
}

export default function CORSAnalysis({ domain, targetURL, onReport }) {
  const [report, setReport] = useState(null)
  const [pending, setPending] = useState(false)
  const [error, setError, failure] = useAnalysisError()
  useReportHydration([targetRequest('/api/server-side/cors/', domain, targetURL)], ([data]) => { if (data) { setReport(data); setError(null) } }, pending)
  useCheckAllStep('cors', () => check(), { retry: () => check(true), busy: pending })
  useAnalysisCheck('server-side', 'cors', report, { loading: pending, error, failure })
  const activeRequest = useRef(null)

  useEffect(() => () => activeRequest.current?.abort(), [])

  async function check(refresh = false) {
    if (activeRequest.current) return
    setError(null)

    let target
    try {
      target = validateTargetURL(targetURL, domain)
    } catch (err) {
      setError(err)
      return
    }

    const controller = new AbortController()
    activeRequest.current = controller
    setPending(true)
    // Preserve the last successful observation during a refresh.

    try {
      const params = new URLSearchParams({
        path: target.pathname || '/',
        scheme: target.protocol.slice(0, -1)
      })
      if (refresh) params.set('refresh', 'true')

      const data = await apiRequest(
        `/api/server-side/cors/${encodeURIComponent(domain)}?${params}`,
        { signal: controller.signal, keepReport: true, errorMessage: 'CORS check failed' }
      )
      if (!controller.signal.aborted) {
        setReport(data)
        onReport?.(data)
      }
    } catch (err) {
      if (!controller.signal.aborted && err.name !== 'AbortError') {
        setError(err)
      }
    } finally {
      if (activeRequest.current === controller) activeRequest.current = null
      if (!controller.signal.aborted) setPending(false)
    }
  }

  const probes = report?.probes || []
  const findings = report?.findings || []
  const complete = report?.status === 'ok'

  return (
    <>
      <p className="panel-description">
        Compare CORS response headers for two synthetic origins using
        unauthenticated GET requests, following up to ten same-host redirects.
      </p>

      <div className="web-actions">
        <button type="button" className="web-check-button"
          disabled={pending || !targetURL.trim()} onClick={() => check()}>
          {pending ? 'Checking…' : 'Check CORS'}
        </button>
        <button type="button" className="web-refresh" aria-label="Refresh CORS analysis"
          title="Refresh CORS analysis" disabled={pending || !report}
          onClick={() => check(true)}>↻</button>
      </div>

      {error && <ErrorNotice message={error} />}
      <APIOutcomeNotice report={report} />

      {report && (
        <>
          <p className="data-source">
            Initial URL: <span className="web-cors-value">{report.target}</span>
            {' · '}{report.cached ? 'Cached result' : 'Live check'}
          </p>

          <p className={complete ? 'web-present' : 'web-review'}>
            {complete
              ? 'Both probes completed'
              : 'Analysis incomplete — the requested response could not be fully assessed'}
          </p>

          <div className="dns-table-wrapper">
            <table className="web-cors-table">
              <thead>
                <tr>
                  <th>Test origin</th>
                  <th>HTTP status</th>
                  <th>Allow-Origin</th>
                  <th>Origin policy</th>
                  <th>Allow-Credentials</th>
                  <th>Vary: Origin / *</th>
                </tr>
              </thead>
              <tbody>
                {probes.map(probe => (
                  <tr key={probe.origin}>
                    <td className="web-cors-value">{probe.origin}</td>
                    <td>{probe.http_status ?? '—'}</td>
                    <td><HeaderValues values={probe.allow_origin} /></td>
                    <td>
                      {probe.error ? (
                        <span className="web-review">{probe.error}</span>
                      ) : (
                        <span className="web-status web-unknown">
                          {policies[probe.origin_policy] || 'Unknown'}
                        </span>
                      )}
                    </td>
                    <td><HeaderValues values={probe.allow_credentials} /></td>
                    <td>{probe.vary_origin == null ? '—' : probe.vary_origin ? 'Yes' : 'No'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <h4>Redirect paths</h4>
          {probes.map(probe => (
            <div key={probe.origin} className="web-cors-redirect-path">
              <p>
                <strong className="web-cors-value">{probe.origin}</strong>
                {' · '}
                {probe.redirect_count ?? 0} / {report.max_redirects ?? 10} redirects followed
              </p>
              <p className="data-source">
                Final URL: <span className="web-cors-value">{probe.final_url || 'Not reached'}</span>
              </p>
              {probe.https_downgrade && (
                <p className="web-review">HTTPS → HTTP redirect observed</p>
              )}

              {probe.redirect_chain?.length > 0 && (
                <details>
                  <summary>View redirect chain</summary>
                  <div className="redirect-chain">
                    {probe.redirect_chain.map((hop, index) => (
                      <div key={index}>
                        <div className="redirect-hop">
                          <span className={`web-status ${hop.http_status >= 200 && hop.http_status < 300 ? 'web-present' : 'web-review'}`}>
                            {hop.http_status}
                          </span>
                          <div className="redirect-hop-info">
                            <strong className="web-cors-value">{hop.url}</strong>
                          </div>
                        </div>
                        {index < probe.redirect_chain.length - 1 && (
                          <div className="redirect-arrow">↓</div>
                        )}
                        {index === probe.redirect_chain.length - 1 &&
                         hop.redirect_to && (
                          <p className="data-source web-cors-value">
                            Next advertised location: {hop.redirect_to}
                          </p>
                        )}
                      </div>
                    ))}
                  </div>
                </details>
              )}
            </div>
          ))}

          <h4>CORS findings</h4>
          {findings.length ? (
            <ul className="web-cors-findings">
              {findings.map(finding => (
                <li key={finding.code}>
                  <span className={`web-status ${finding.severity === 'warning' ? 'web-review' : 'web-unknown'}`}>
                    {finding.severity === 'warning' ? 'Review' : 'Informational'}
                  </span>
                  <strong>{finding.title}</strong>
                  <p>{finding.detail}</p>
                </li>
              ))}
            </ul>
          ) : (
            <p className="pending">
              {complete
                ? 'No CORS findings in the two sampled responses.'
                : 'Insufficient observations to draw a conclusion.'}
            </p>
          )}
        </>
      )}

      <p className="data-source">
        No credentials, browser execution or preflight requests. Redirect probes assess the final
        response headers, not end-to-end browser CORS enforcement. Findings do not establish exploitability.
      </p>
    </>
  )
}
