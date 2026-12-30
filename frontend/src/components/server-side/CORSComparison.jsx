import { useEffect, useRef, useState } from 'react'
import { apiRequest } from '../../api/client'
import { comparisonTargets, corsDifferences } from '../../utils/corsComparison'
import { formatDateTime } from '../../utils/formatters'

export default function CORSComparison({ domain, targetURL }) {
  const [paths, setPaths] = useState(() => {
    try { return [...new Set([new URL(targetURL).pathname, '/'])].join('\n') + '\n' } catch { return '/\n' }
  })
  const [rows, setRows] = useState([])
  const [error, setError] = useState('')
  const [pending, setPending] = useState(false)
  const [cancelled, setCancelled] = useState(false)
  const request = useRef(null)
  useEffect(() => () => request.current?.abort(), [])

  async function compare() {
    if (request.current) return
    let targets
    try { targets = comparisonTargets(paths, domain, targetURL) }
    catch (err) { setError(err.message); return }
    setError('')
    setRows([])
    setCancelled(false)
    setPending(true)
    const controller = new AbortController()
    request.current = controller
    try {
      for (const url of targets) {
        if (controller.signal.aborted) break
        const target = new URL(url)
        const params = new URLSearchParams({ path: target.pathname, scheme: target.protocol.slice(0, -1) })
        let row
        try {
          const report = await apiRequest('/api/server-side/cors/' + encodeURIComponent(domain) + '?' + params, {
            signal: controller.signal, keepReport: true, errorMessage: 'CORS comparison lookup failed'
          })
          row = { url, report }
        } catch (err) {
          if (controller.signal.aborted) break
          row = { url, error: err.message }
        }
        if (!controller.signal.aborted) setRows(previous => [...previous, row])
      }
    } finally {
      if (request.current === controller) request.current = null
      if (!controller.signal.aborted) setPending(false)
    }
  }
  function cancel() {
    request.current?.abort()
    setPending(false)
    setCancelled(true)
  }
  const differences = corsDifferences(rows)
  return <div className="web-csp-correlation">
    <h4>CORS Path Comparison</h4>
    <p className="panel-description">Compare the same two synthetic origins across 2–5 selected paths of this host and scheme. Uses unauthenticated GET checks; no credentials or custom request payloads.</p>
    <label htmlFor="cors-comparison-paths">Paths (one per line)</label>
    <textarea className="sitecheck-path-input" id="cors-comparison-paths" rows={4} value={paths}
      placeholder={'/\n/api/status'} disabled={pending} onChange={e => setPaths(e.target.value)} />
    <div className="web-actions"><button type="button" className="web-check-button" disabled={pending} onClick={compare}>{pending ? 'Comparing…' : 'Compare paths'}</button>
      {pending && <button type="button" onClick={cancel}>Cancel</button>}</div>
    {error && <p role="alert" className="web-review">{error}</p>}
    {cancelled && <p className="data-source">Comparison cancelled. Completed observations are retained.</p>}
    {differences !== null && <p className={differences ? 'web-review' : 'data-source'}>
      {differences ? 'Differences observed across completed path samples.' : 'No differences in the completed samples.'} Incomplete checks are excluded.
    </p>}
    {rows.length > 0 && <div className="dns-table-wrapper"><table className="web-cors-table">
      <thead><tr><th>Path / outcome</th><th>Test origin</th><th>HTTP / final URL</th><th>Allow-Origin / policy</th><th>Credentials</th><th>Vary: Origin / *</th></tr></thead>
      <tbody>{rows.flatMap(row => {
        const probes = row.report?.probes?.length ? row.report.probes : [null]
        return probes.map((probe, index) => <tr key={row.url + ':' + index}>
          <td className="web-cors-value">{row.url}<div className="data-source">{row.report?.api?.status || 'error'} · {formatDateTime(row.report?.api?.checked_at, { utc: true })}{row.report?.api?.cached ? ' · cached' : ''}</div>{row.error || row.report?.api?.error?.message}</td>
          <td>{probe?.origin || '—'}</td><td>{probe?.http_status ?? '—'}<div className="data-source">{probe?.final_url}</div>{probe?.error}</td>
          <td>{probe?.allow_origin?.join(' · ') || '—'}<div>{probe?.origin_policy || '—'}</div></td>
          <td>{probe?.credentials_advertised == null ? '—' : probe.credentials_advertised ? 'Advertised' : 'Not advertised'}</td>
          <td>{probe?.vary_origin == null ? '—' : probe.vary_origin ? 'Yes' : 'Not observed'}</td>
        </tr>)
      })}</tbody>
    </table></div>}
    <p className="data-source">Differences may be intentional for public and authenticated resources. Only sampled GET responses are compared; no authenticated data access or cross-origin exploitability is established. These comparisons do not replace the selected URL's CORS check.</p>
  </div>
}
