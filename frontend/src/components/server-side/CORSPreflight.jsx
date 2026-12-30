import { useAnalysisError } from '../../hooks/useAnalysisError'
import { useCheckAllStep } from '../../hooks/useCheckAll'
import { useAnalysisCheck } from '../../hooks/useAnalysisStatus'
import { useEffect, useRef, useState } from 'react'
import { apiRequest } from '../../api/client'
import { validateTargetURL } from '../../hooks/useServerSecurity'
import ErrorNotice from '../shared/ErrorNotice'
import APIOutcomeNotice from '../shared/APIOutcomeNotice'

const decisions = {
  options_received: 'OPTIONS response received', options_not_supported: 'OPTIONS not supported for this URL',
  sample_allowed: 'Sample preflight allowed without credentials',
  sample_not_allowed: 'Sample preflight allowance not established', inconclusive: 'Inconclusive'
}
const responseHeaders = ['allow', 'access-control-allow-origin', 'access-control-allow-methods',
  'access-control-allow-headers', 'access-control-allow-credentials', 'access-control-max-age', 'vary']

export default function CORSPreflight({ domain, targetURL, report, onReport }) {
  const [pending, setPending] = useState(false)
  const [error, setError, failure] = useAnalysisError()
  useCheckAllStep('preflight', () => check(), { retry: () => check(true), busy: pending })
  useAnalysisCheck('server-side', 'preflight', report, { loading: pending, error, failure })
  const active = useRef(null)
  useEffect(() => () => active.current?.abort(), [])
  async function check(refresh = false) {
    if (active.current) return
    setError(null)
    let target
    try { target = validateTargetURL(targetURL, domain) }
    catch (err) { setError(err); return }
    const controller = new AbortController()
    active.current = controller
    setPending(true)
    try {
      const params = new URLSearchParams({ path: target.pathname || '/', scheme: target.protocol.slice(0, -1) })
      if (refresh) params.set('refresh', 'true')
      const data = await apiRequest(`/api/server-side/cors-preflight/${encodeURIComponent(domain)}?${params}`,
        { signal: controller.signal, keepReport: true, errorMessage: 'OPTIONS check failed' })
      if (!controller.signal.aborted) onReport(data)
    } catch (err) {
      if (!controller.signal.aborted) setError(err)
    } finally {
      if (active.current === controller) active.current = null
      if (!controller.signal.aborted) setPending(false)
    }
  }
  return <section className="web-policy-detail">
    <h4>OPTIONS &amp; CORS preflight</h4>
    <p className="panel-description">Optional check of the selected URL: plain OPTIONS and one synthetic preflight advertising PUT and Content-Type. No PUT request, credentials or redirects.</p>
    <div className="web-actions">
      <button className="web-check-button" type="button" disabled={pending} onClick={() => check()}>{pending ? 'Checking…' : 'Check OPTIONS / preflight'}</button>
      <button className="web-refresh" type="button" title="Refresh OPTIONS / preflight" aria-label="Refresh OPTIONS / preflight" disabled={pending || !report} onClick={() => check(true)}>↻</button>
    </div>
    {error && <ErrorNotice message={error} />}
    <APIOutcomeNotice report={report} />
    {report && <>
      <p className="data-source">{report.target} · {report.cached ? 'Cached result' : 'Live check'} · Origin: {report.origin} · Requested method: {report.requested_method} · Requested header: {report.requested_header}</p>
      {report.probes?.map(probe => <div className="web-policy-group" key={probe.kind}>
        <h5>{probe.kind === 'options' ? 'Plain OPTIONS' : 'CORS preflight'} · HTTP {probe.http_status ?? '—'}</h5>
        <p className={probe.status === 'incomplete' ? 'web-review' : 'web-unknown'}>{decisions[probe.decision] || probe.decision}{probe.error ? ' — ' + probe.error : ''}</p>
        <div className="sitecheck-compact-table"><table>
          <thead><tr><th>Response header</th><th>Value</th></tr></thead>
          <tbody>{responseHeaders.filter(name => probe.kind === 'preflight' || name === 'allow').map(name => <tr key={name}>
            <td>{name}</td><td className="web-cors-value">{probe.headers?.[name]?.join(' · ') || '—'}</td>
          </tr>)}</tbody>
        </table></div>
        {probe.credentials_sample_allowed != null && <p className="data-source">Credentialed sample header prerequisites: {probe.credentials_sample_allowed ? 'Advertised' : 'Not established'}. No credentialed request was sent.</p>}
      </div>)}
      {!report.probes?.some(probe => probe.kind === 'preflight') && <p className="pending">Preflight not attempted after an incomplete OPTIONS response.</p>}
    </>}
    <p className="data-source">Allow and CORS headers advertise policy, not proof that a method is implemented, authorized or exploitable. Browser behavior and resource response were not tested.</p>
  </section>
}
