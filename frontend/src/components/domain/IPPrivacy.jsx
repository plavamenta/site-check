import { useState } from 'react'
import { useAnalysisError } from '../../hooks/useAnalysisError'
import { useAnalysisRequest } from '../../hooks/useAnalysisRequest'
import { useCheckAll, useCheckAllStep } from '../../hooks/useCheckAll'
import AnalysisState from '../shared/AnalysisState'
import { useAnalysisCheck } from '../../hooks/useAnalysisStatus'
import ErrorNotice from '../shared/ErrorNotice'
import { useReportHydration } from '../../hooks/useReportTransfer'
import { apiRequest } from '../../api/client'
import { formatDateTime } from '../../utils/formatters'

function IPPrivacy({ addresses = [] }) {

  const [selectedIP, setSelectedIP] = useState('')
  const batch = useCheckAll()
  const [result, setResult] = useState(null)
  const [error, setError, failure] = useAnalysisError()
  const uniqueAddresses = [...new Set(addresses)]
  const currentIP = uniqueAddresses.includes(selectedIP) ? selectedIP : uniqueAddresses[0] || ''
  const { pending, run } = useAnalysisRequest(currentIP, Boolean(currentIP))
  const loading = Boolean(pending)
  useReportHydration(uniqueAddresses.map(ip => '/api/ip-privacy/' + encodeURIComponent(ip)), values => {
    const match = values.find(raw => raw?.ip && uniqueAddresses.includes(raw.ip))
    if (match) setSelectedIP(match.ip)
  }, loading)
  useReportHydration([currentIP ? '/api/ip-privacy/' + encodeURIComponent(currentIP) : null], ([data]) => {
    if (data?.ip === currentIP) { setResult(data); setError(null) }
  }, loading)
  useAnalysisCheck('network', 'privacy', result, { loading, error, failure,
    findings: ['vpn', 'proxy', 'tor', 'residential_proxy'].filter(key => result?.[key] === true).map(key => ({
      severity: 'Informational', title: key.replace('_', ' ').toUpperCase() + ' indicator',
      detail: 'Provider-reported IP privacy indicator' + (result.ip ? ' for ' + result.ip : '') + '; not evidence of compromise.', panel: 'network-privacy'
    }))
  })

  useCheckAllStep('privacy', handleLookup, { busy: loading, skipReason: !currentIP ? 'No public IP available' : null })

  function handleLookup() {
    return run(true, async signal => {
      setError(null)
      setResult(null)
      try {
        const data = await apiRequest(
          `/api/ip-privacy/${encodeURIComponent(currentIP)}`,
          { signal, errorMessage: 'IP privacy lookup failed' }
        )
        signal.throwIfAborted()
        if (data.error) throw new Error(data.error)
        setResult(data)
      } catch (err) {
        if (!signal.aborted) setError(err)
      }
    })
  }

  function displayStatus(value) {

    if (value === true) {

      return (
        <span className="privacy-detected">
          Detected
        </span>
      )

    }

    if (value === false) {

      return (
        <span className="privacy-not-detected">
          Not detected
        </span>
      )

    }

    return (
      <span className="privacy-unknown">
        Not available
      </span>
    )
  }

function formatDate(value) {
  return formatDateTime(value, {
    utc: true,
    compact: true,
    fallback: '—',
    invalidFallback: 'Not available'
  })
}

  const fields = [
    {
      label: 'Anonymous IP',
      value: result?.is_anonymous
    },
    {
      label: 'VPN',
      value: result?.vpn
    },
    {
      label: 'Proxy',
      value: result?.proxy
    },
    {
      label: 'Tor Exit Node',
      value: result?.tor
    },
    {
      label: 'Hosting',
      value: result?.hosting
    },
    {
      label: 'Residential Proxy',
      value: result?.residential_proxy
    }
  ]

  return (

    <section className="panel">

      <div className="section-heading">


        <span className="dns-source-badge">
          ProxyCheck.io
        </span>

      </div>

      <p className="panel-description">
        Detection of known VPN services, proxies,
        Tor nodes and anonymization infrastructure
        associated with the selected IP address.
      </p>

      {uniqueAddresses.length > 0 ? (

        <div className="privacy-controls">

          <select
            aria-label="Select IP address"
            value={currentIP}
            disabled={loading || batch?.running}
            onChange={(e) => {
              setSelectedIP(e.target.value)
              setResult(null)
              setError(null)
            }}
          >

            {uniqueAddresses.map((ip) => (

              <option key={ip} value={ip}>
                {ip}
              </option>

            ))}

          </select>

          <button
            onClick={handleLookup}
            disabled={loading || batch?.running}
          >
            {loading ? 'Checking...' : 'Check IP'}
          </button>

        </div>

      ) : (

        <p className="pending">
          No public IP addresses available.
        </p>

      )}

      {loading && (
        <AnalysisState kind="loading">Retrieving IP privacy information...</AnalysisState>
      )}

      {error && (
        <ErrorNotice message={error} />
      )}

      {result && result.ip === currentIP && (

        <>

          <div className="info-grid">

            {fields.map((field) => (

              <div
                className="info-card"
                key={field.label}
              >

                <span>{field.label}</span>

                <strong>
                  {displayStatus(field.value)}
                </strong>

              </div>

            ))}

            <div className="info-card">

              <span>Anonymization Provider</span>

              <strong>
                {result.service || '—'}
              </strong>

            </div>

            <div className="info-card">

              <span>Detection Confidence</span>

              <strong>
                {typeof result.confidence === 'number'
                  ? `${result.confidence}%`
                  : '—'}
              </strong>

            </div>

            <div className="info-card">

              <span>Last Seen</span>

              <strong>
                {formatDate(result.last_seen)}
              </strong>

            </div>

          </div>

          {fields.every(
            (field) => typeof field.value !== 'boolean'
          ) && (

            <p className="pending">
              No privacy indicators were returned.
            </p>

          )}

          <p className="data-source">
            Source: {result.source || 'ProxyCheck.io'}
            {' · '}
            {result.ip}
            {' · Checked at: '}
            {formatDate(result.checked_at)}
          </p>

        </>

      )}

      <p className="data-source">
        Hosting, proxy and anonymization indicators
        do not necessarily indicate malicious activity.
        Detection confidence reflects the provider's
        confidence in identified activity, not the
        probability that a website is malicious.
      </p>

    </section>

  )
}

export default IPPrivacy
