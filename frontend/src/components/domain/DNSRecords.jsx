import { useCheckAllStep } from '../../hooks/useCheckAll'
import AnalysisState from '../shared/AnalysisState'
import { useAnalysisCheck } from '../../hooks/useAnalysisStatus'
import APIOutcomeNotice from '../shared/APIOutcomeNotice'
import ErrorNotice from '../shared/ErrorNotice'
import { useReportHydration, useTransferredResponse } from '../../hooks/useReportTransfer'
import { apiRequest } from '../../api/client'
import { useState, useEffect } from 'react'

function DNSRecords({ domain }) {

  const [resolver, setResolver] = useState('cloudflare')
  const [result, setResult] = useState(null)

useReportHydration(['/api/dns-records/' + encodeURIComponent(domain)], ([data]) => { if (data) setResolver('cloudflare') })
const reportRecords = useTransferredResponse('/api/dns-records/' + encodeURIComponent(domain) + '?resolver=' + encodeURIComponent(resolver))
const [attempt, setAttempt] = useState({ count: 0, replaces: null })
const imported = reportRecords !== attempt.replaces ? reportRecords : null
function retry() {
  setResult(null)
  setAttempt(previous => ({ count: previous.count + 1, replaces: reportRecords }))
}
useEffect(() => {
  if (imported && Array.isArray(imported.records)) return
  const controller = new AbortController()

  async function fetchRecords() {
    try {
      const data = await apiRequest(
        `/api/dns-records/${encodeURIComponent(domain)}?resolver=${encodeURIComponent(resolver)}`,
        {
          signal: controller.signal,
          keepReport: true, errorMessage: 'DNS lookup failed'
        }
      )

      if (!controller.signal.aborted) {
        setResult({ domain, resolver, data })
      }
    } catch (err) {
      if (err.name !== 'AbortError' && !controller.signal.aborted) {
        setResult({ domain, resolver, error: err.message, failure: err })
      }
    }
  }

  fetchRecords()

  return () => controller.abort()
}, [domain, resolver, imported, attempt])


  const current = imported && Array.isArray(imported.records) ? { domain, resolver, data: imported } :
    result?.domain === domain &&
    result?.resolver === resolver
      ? result
      : null

  const loading = !current

  const data = current?.data

  const error = current?.error
  useCheckAllStep('dns', null, { retry, busy: loading, skipReason: error })
  useAnalysisCheck('general', 'dns', data, { loading, error, failure: current?.failure })


  function getStatusClass(status) {

    switch (status) {

      case 'Resolved':
        return 'dns-resolved'

      case 'NXDOMAIN':
        return 'dns-nxdomain'

      case 'Timeout':
      case 'Failed':
        return 'dns-unknown'

      default:
        return 'dns-unverified'

    }

  }


  return (

    <section className="panel">

      <div className="section-heading dns-panel-heading">

        <select
          className="dns-resolver-select"
          aria-label="Select DNS resolver"
          value={resolver}
          onChange={(e) =>
            setResolver(e.target.value)
          }
        >

          <option value="cloudflare">
            Cloudflare (1.1.1.1)
          </option>

          <option value="google">
            Google (8.8.8.8)
          </option>

          <option value="quad9">
            Quad9 (9.9.9.9)
          </option>

          <option value="opendns">
            OpenDNS (208.67.222.222)
          </option>

          <option value="system">
            System DNS
          </option>

        </select>

      </div>

      <p className="panel-description">
        Detailed DNS records and TTL values
        retrieved from the selected resolver.
      </p>

      {loading && (
        <AnalysisState kind="loading">Retrieving DNS records...</AnalysisState>
      )}

      {error && (
        <ErrorNotice message={error} />
      )}

      <APIOutcomeNotice report={data} />

      {data && (

        <>

          <div className="dns-table-wrapper">

            <table className="detailed-dns-table">

              <thead>
                <tr>
                  <th>Type</th>
                  <th>Value</th>
                  <th>TTL</th>
                  <th>Status</th>
                </tr>
              </thead>

              <tbody>

                {data.records.map((record) => (

                  <tr key={record.type}>

                    <td className="dns-record-type">
                      {record.type}
                    </td>

                    <td>

                      {record.values.length > 0 ? (

                        <div className="dns-values">

                          {record.values.map(
                            (value, index) => (

                              <div key={index}>
                                {value}
                              </div>

                            )
                          )}

                        </div>

                      ) : (

                        <span className="pending">
                          {record.error || '—'}
                        </span>

                      )}

                      {record.name
                        .replace(/\.$/, '') !== domain && (
                          <small className="data-source">
                            Record owner: {record.name}
                          </small>
                      )}

                    </td>

                    <td className="dns-ttl">

                      {record.ttl != null
                        ? `${record.ttl} s`
                        : '—'}

                    </td>

                    <td>

                      <span
                        className={`dns-status-badge ${
                          getStatusClass(record.status)
                        }`}
                      >
                        {record.status}
                      </span>

                    </td>

                  </tr>

                ))}

              </tbody>

            </table>

          </div>

          <p className="data-source">

            Source: {data.resolver_name}

            {data.resolver_address && (
              <> ({data.resolver_address})</>
            )}

            {' '}· Queried at:{' '}

            {new Date(
              data.queried_at
            ).toLocaleString('en-GB')}

          </p>

        </>

      )}

    </section>

  )

}

export default DNSRecords
