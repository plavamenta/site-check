import { useState } from 'react'
import { useAnalysisError } from '../../hooks/useAnalysisError'
import { useAnalysisRequest } from '../../hooks/useAnalysisRequest'
import { useCheckAllStep } from '../../hooks/useCheckAll'
import { useAnalysisCheck } from '../../hooks/useAnalysisStatus'
import APIOutcomeNotice from '../shared/APIOutcomeNotice'
import ErrorNotice from '../shared/ErrorNotice'
import { useReportHydration } from '../../hooks/useReportTransfer'
import { apiRequest } from '../../api/client'

function DNSSecurity({ domain }) {

  const [result, setResult] = useState(null)
  const { pending, run } = useAnalysisRequest(domain)
  const loading = Boolean(pending)
  const [error, setError, failure] = useAnalysisError()
  const [selector, setSelector] = useState('')
  useReportHydration(['/api/dns-security/' + encodeURIComponent(domain)], ([data]) => { if (data) setSelector('') }, loading)
  useReportHydration(['/api/dns-security/' + encodeURIComponent(domain) + (selector.trim() ? '?' + new URLSearchParams({ selector: selector.trim() }) : '')], ([data]) => { if (data) { setResult(data); setError(null) } }, loading)
  useCheckAllStep('dns-security', () => handleCheck(selector.trim()), { busy: loading })
  useAnalysisCheck('general', 'dns-security', result, { loading, error, failure,
    findings: ['spf', 'dmarc'].flatMap(key => {
      const status = result?.[key]?.status
      return ['Invalid policy', 'Multiple SPF records', 'Multiple DMARC records'].includes(status)
        ? [{ severity: 'Review', title: key.toUpperCase() + ' configuration', detail: status, panel: 'domain-dns-security' }] : []
    })
  })

  function handleCheck(dkimSelector = '') {
    return run(true, async signal => {
      setError(null)
      try {
        const params = new URLSearchParams()
        if (dkimSelector) params.set('selector', dkimSelector)
        const query = params.toString()
        const data = await apiRequest(
          `/api/dns-security/${encodeURIComponent(domain)}${query ? `?${query}` : ''}`,
          { signal, keepReport: true, errorMessage: 'DNS security failed' }
        )
        signal.throwIfAborted()
        setResult(data)
      } catch (err) {
        if (!signal.aborted) setError(err)
      }
    })
  }


  function statusClass(status) {

    switch (status) {

      case 'Validated':
      case 'Present':
      case 'Reject':
      case 'Key record present':
        return 'dns-resolved'

      case 'Quarantine':
      case 'None':
      case 'No DS observed':
      case 'Unavailable':
      case 'Unknown':
      case 'Not validated':
      case 'Search incomplete':
        return 'dns-unknown'

      case 'Invalid policy':
      case 'Multiple SPF records':
      case 'Multiple DMARC records':
        return 'dns-nxdomain'

      default:
        return 'dns-unverified'

    }

  }


  const fields = [

    {
      label: 'DNSSEC',
      value: result?.dnssec?.status
    },

    {
      label: 'CAA',
      value: result?.caa?.status
    },

    {
      label: 'SPF',
      value: result?.spf?.status
    },

    {
      label: 'DMARC',
      value: result?.dmarc?.status
    },

    {
      label: 'DKIM',
      value: result?.dkim?.status
    },

    {
      label: 'Mail Infrastructure',
      value: result?.mx?.status
    }

  ]


  const securityRecords = [

    {
      name: 'SPF',
      details: result?.spf
    },

    {
      name: 'DMARC',
      details: result?.dmarc
    },

    {
      name: 'CAA',
      details: result?.caa
    },

    {
      name: 'MX',
      details: result?.mx
    },

    {
      name: 'DKIM',
      details: result?.dkim
    }

  ]


  return (

    <section className="panel">

      <div className="section-heading dns-panel-heading">

        <span className="dns-source-badge">
          Google DoH
        </span>

      </div>

      <p className="panel-description">
        DNS authentication, certificate issuance
        policies and email security configuration.
      </p>

      <button
        className="verify-button"
        disabled={loading}
        onClick={() =>
          handleCheck(selector.trim())
        }
      >
        {loading
          ? 'Checking DNS Security...'
          : 'Check DNS Security'}
      </button>

      {error && (
        <ErrorNotice message={error} />
      )}

      <div className="info-grid dns-security-grid">

        {fields.map((field) => (

          <div
            className="info-card"
            key={field.label}
          >

            <span>{field.label}</span>

            <strong>

              <span
                className={`dns-status-badge ${
                  statusClass(field.value)
                }`}
              >
                {field.value || (
                  loading
                    ? 'Checking...'
                    : 'Not checked'
                )}
              </span>

            </strong>

          </div>

        ))}

      </div>

      <APIOutcomeNotice report={result} />

      {result && (

        <>

          <h4>DNSSEC Validation Details</h4>

          <div className="dns-security-record">

            <p>
              Authenticated response:{' '}
              {result.dnssec.authenticated
                ? 'Yes'
                : 'Not confirmed'}
            </p>

            {result.dnssec.ds_records.map(
              (record, index) => (
                <div
                  key={index}
                  className="dns-security-value"
                >
                  {record}
                </div>
              )
            )}

            {result.dnssec.error && (
              <p className="pending">
                {result.dnssec.error}
              </p>
            )}

          </div>

          <h4>DNS Security Records</h4>

          {securityRecords.map((item) => (

            <div
              className="dns-security-record"
              key={item.name}
            >

              <div className="section-heading">

                <strong>{item.name}</strong>

                <span
                  className={`dns-status-badge ${
                    statusClass(item.details?.status)
                  }`}
                >
                  {item.details?.status}
                </span>

              </div>

              {item.details?.policy && (
                <p className="pending">
                  Policy: {item.details.policy}
                </p>
              )}

              {item.details?.record_domain && (
                <p className="pending">
                  Policy found at:{' '}
                  {item.details.record_domain}
                </p>
              )}

              {item.details?.error && (
                <p className="pending">
                  {item.details.error}
                </p>
              )}

              {item.details?.records?.length > 0 ? (

                item.details.records.map(
                  (record, index) => (

                    <div
                      className="dns-security-value"
                      key={index}
                    >
                      {record}
                    </div>

                  )
                )

              ) : (

                <p className="pending">
                  No record data available.
                </p>

              )}

            </div>

          ))}

          <h4>DKIM Lookup</h4>

          <p className="panel-description">
            Enter a known DKIM selector
            to check its published key.
          </p>

          <form
            className="subdomain-controls"
            onSubmit={(e) => {
              e.preventDefault()
              handleCheck(selector.trim())
            }}
          >

            <input
              className="subdomain-search"
              type="text"
              placeholder="e.g. selector1"
              aria-label="DKIM selector"
              value={selector}
              maxLength={63}
              disabled={loading}
              onChange={(e) =>
                setSelector(e.target.value)
              }
            />

            <button
              type="submit"
              className="verify-button"
              disabled={
                loading || !selector.trim()
              }
            >
              Verify DKIM
            </button>

          </form>

          <p className="data-source">
            Email policy domain:
            {' '}{result.registered_domain}
          </p>

        </>

      )}

      <p className="data-source">
        Source: Google Public DNS over HTTPS.
        Published security records do not by
        themselves prove effective enforcement.
      </p>

    </section>

  )

}

export default DNSSecurity
