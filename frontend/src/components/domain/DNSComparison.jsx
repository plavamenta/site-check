import { useState } from 'react'
import { useAnalysisError } from '../../hooks/useAnalysisError'
import { useAnalysisRequest } from '../../hooks/useAnalysisRequest'
import { useCheckAllStep } from '../../hooks/useCheckAll'
import { useAnalysisCheck } from '../../hooks/useAnalysisStatus'
import ErrorNotice from '../shared/ErrorNotice'
import APIOutcomeNotice from '../shared/APIOutcomeNotice'
import { useReportHydration } from '../../hooks/useReportTransfer'
import { apiRequest } from '../../api/client'


const ADDRESS_STATUS_LABELS = {
  ok: 'Observed', no_data: 'No addresses observed', partial: 'Partial',
  unavailable: 'Unavailable', blocked: 'Blocked', rate_limited: 'Rate limited', error: 'Failed'
}

function DNSComparison({ domain, resolutionSource, addressStatus }) {

  const [result, setResult] = useState(null)
  const { pending, run } = useAnalysisRequest(domain)
  const loading = Boolean(pending)
  const [error, setError, failure] = useAnalysisError()

  useReportHydration(['/api/dns-comparison/' + encodeURIComponent(domain)], ([data]) => { if (Array.isArray(data?.resolvers)) { setResult(data); setError(null) } }, loading)

  useAnalysisCheck('general', 'dns-comparison', result, {loading, error, failure})
  function handleCompare(refresh = false) {
    return run(true, async signal => {
      setError(null)
      setResult(null)
      try {
        const data = await apiRequest(
          `/api/dns-comparison/${encodeURIComponent(domain)}`,
          { signal, refresh, keepReport: true, errorMessage: 'DNS comparison failed' }
        )
        signal.throwIfAborted()
        setResult(data)
      } catch (err) {
        if (!signal.aborted) setError(err)
      }
    })
  }

  useCheckAllStep('dns-comparison', () => handleCompare(), { retry: () => handleCompare(true), busy: loading })

  return (

    <section className="panel">

      <div className="section-heading">

        <h3>DNS Resolver Comparison</h3>

        {result && (
          <span className={`dns-status-badge ${
            result.different_responses === false
              ? 'dns-resolved'
              : 'dns-unknown'
          }`}>
            {result.different_responses === null
              ? 'Insufficient results'
              : result.different_responses
                ? 'Different responses'
                : 'Matching responses'}
          </span>
        )}

      </div>

      <p className="panel-description">
        Compare DNS responses from multiple
        public and system resolvers.
      </p>

      <button
        className="verify-button"
        onClick={handleCompare}
        disabled={loading}
      >
        {loading
          ? 'Comparing resolvers...'
          : 'Compare DNS Resolvers'}
      </button>

      {error && (
        <ErrorNotice message={error} />
      )}

      <APIOutcomeNotice report={result} />

      {result && (

        <>

          <div className="dns-comparison-summary">

            <div className="info-card">
              <span>Resolvers Queried</span>
              <strong>
                {result.resolvers.length}
              </strong>
            </div>

            <div className="info-card">
              <span>Unique IPv4 Addresses</span>
              <strong>
                {result.unique_ipv4.length}
              </strong>
            </div>

            <div className="info-card">
              <span>Unique IPv6 Addresses</span>
              <strong>
                {result.unique_ipv6.length}
              </strong>
            </div>

          </div>

          <div className="dns-table-wrapper">

            <table className="ip-table">

              <thead>
                <tr>
                  <th>Resolver</th>
                  <th>DNS Server</th>
                  <th>IPv4 Addresses</th>
                  <th>IPv6 Addresses</th>
                  <th>Lookup Time</th>
                  <th>Errors</th>
                </tr>
              </thead>

              <tbody>

                {result.resolvers.map((item) => (

                  <tr key={item.resolver}>

                    <td>
                      {item.resolver}
                    </td>

                    <td>
                      {item.server}
                    </td>

                    <td className="subdomain-ip">
                      {item.ipv4.join('\n') || '—'}
                    </td>

                    <td className="subdomain-ip">
                      {item.ipv6.join('\n') || '—'}
                    </td>

                    <td>
                      {item.response_time} ms
                    </td>

                    <td>
                      {Object.entries(item.errors)
                        .map(([type, message]) =>
                          `${type}: ${message}`
                        ).join(', ') || '—'}
                    </td>

                  </tr>

                ))}

              </tbody>

            </table>

          </div>

        </>

      )}

      {typeof resolutionSource === 'string' && resolutionSource && (

        <p className="data-source">
          DNS source used for main analysis:
          {' '}{resolutionSource}
        </p>

      )}

      {addressStatus && typeof addressStatus === 'object' && !Array.isArray(addressStatus) && (
        <p className="data-source">
          Main analysis address coverage:
          {' '}IPv4 — {Object.hasOwn(ADDRESS_STATUS_LABELS, addressStatus.ipv4) ? ADDRESS_STATUS_LABELS[addressStatus.ipv4] : 'Unknown'}
          {' · '}IPv6 — {Object.hasOwn(ADDRESS_STATUS_LABELS, addressStatus.ipv6) ? ADDRESS_STATUS_LABELS[addressStatus.ipv6] : 'Unknown'}
        </p>
      )}

      <p className="data-source">
        Different DNS responses do not necessarily
        indicate malicious activity.
      </p>

    </section>

  )
}

export default DNSComparison
