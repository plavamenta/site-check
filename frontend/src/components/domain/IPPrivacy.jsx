
import { useState } from 'react'

function IPPrivacy({ addresses = [] }) {

  const [selectedIP, setSelectedIP] = useState('')
  const [result, setResult] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)

  const uniqueAddresses = [...new Set(addresses)]

  const currentIP = uniqueAddresses.includes(selectedIP)
    ? selectedIP
    : uniqueAddresses[0] || ''

  async function handleLookup() {

    if (!currentIP || loading) return

    setLoading(true)
    setError(null)
    setResult(null)

    try {

      const response = await fetch(
        `/api/ip-privacy/${encodeURIComponent(currentIP)}`
      )

      const data = await response.json()

      if (!response.ok || data.error) {

        throw new Error(
          data.error ||
          data.detail ||
          'IP privacy lookup failed'
        )

      }

      setResult(data)

    } catch (err) {

      setError(err.message)

    } finally {

      setLoading(false)

    }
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

    if (!value) return '—'

    const date = new Date(value)

    if (Number.isNaN(date.getTime())) {
      return 'Not available'
    }

    return date.toLocaleString('en-GB', {
      day: '2-digit',
      month: 'short',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      timeZone: 'UTC'
    }) + ' UTC'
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

        <h3>Network Privacy &amp; Proxy Detection</h3>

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
            disabled={loading}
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
            disabled={loading}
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
        <p className="pending">
          Retrieving IP privacy information...
        </p>
      )}

      {error && (
        <p className="error">{error}</p>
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
