import { useState } from 'react'

function ReverseIP({ addresses = [] }) {

  const [selectedIP, setSelectedIP] = useState('')
  const [result, setResult] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)

  const uniqueAddresses = [...new Set(addresses)]

  const currentIP = uniqueAddresses.includes(selectedIP)
    ? selectedIP
    : uniqueAddresses[0] || ''

  function formatDate(value) {

    if (!value) return 'Not available'

    const date = new Date(value)

    if (Number.isNaN(date.getTime())) {
      return 'Not available'
    }

    return date.toLocaleDateString('en-GB', {
      day: 'numeric',
      month: 'short',
      year: 'numeric',
      timeZone: 'UTC'
    })
  }

  async function handleLookup() {

    if (!currentIP || loading) return

    setLoading(true)
    setError(null)
    setResult(null)

    try {

      const response = await fetch(
        `/api/reverse-ip/${encodeURIComponent(currentIP)}`
      )

      const data = await response.json()

      if (!response.ok || data.error) {
        throw new Error(
          data.error || 'Reverse IP lookup failed'
        )
      }

      setResult(data)

    } catch (err) {

      setError(err.message)

    } finally {

      setLoading(false)

    }
  }

  return (
    <div className="reverse-ip-content">

      {result && (
        <div className="section-heading">
          <span className="status-count">
            {result.total_found} domains returned
          </span>
        </div>
      )}

      <p className="panel-description">
        Discover current and historical DNS
        resolutions associated with an IP address.
      </p>

      {uniqueAddresses.length > 0 ? (

        <div className="reverse-ip-controls">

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

            {uniqueAddresses.map((address) => (
              <option
                key={address}
                value={address}
              >
                {address}
              </option>
            ))}

          </select>

          <button
            type="button"
            className="reverse-ip-lookup"
            onClick={handleLookup}
            disabled={loading}
          >
            {loading ? 'Looking up...' : 'Lookup'}
          </button>

        </div>

      ) : (

        <p className="pending">
          No IP addresses available.
        </p>

      )}

      {loading && (
        <p className="pending">
          Retrieving VirusTotal results...
        </p>
      )}

      {error && (
        <p className="error">{error}</p>
      )}

      {result && (

        <>

          <div className="section-heading">

            <p className="panel-description">
              Results for {result.ip}
            </p>

            {result.total_records != null && (
              <span className="status-count">
                {result.total_records} resolution records
              </span>
            )}

          </div>

          {result.potentially_truncated && (
            <p className="pending">
              Showing the first page of results.
              Additional historical records may be available.
            </p>
          )}

          {result.resolutions.length > 0 ? (

            <div className="dns-table-wrapper">

              <table className="ip-table">

                <thead>
                  <tr>
                    <th>#</th>
                    <th>Associated Domain</th>
                    <th>Last Observed</th>
                    <th>Resolver</th>
                  </tr>
                </thead>

                <tbody>

                  {result.resolutions.map((item, index) => (
                    <tr key={item.domain}>

                      <td>{index + 1}</td>

                      <td className="ip-address">
                        {item.domain}
                      </td>

                      <td>
                        {formatDate(item.last_seen)}
                      </td>

                      <td>
                        {item.resolver || 'Unknown'}
                      </td>

                    </tr>
                  ))}

                </tbody>

              </table>

            </div>

          ) : (

            <p className="pending">
              No associated domains found.
            </p>

          )}

        </>

      )}

      <p className="data-source">
        Source: VirusTotal · Passive DNS intelligence
      </p>

    </div>
  )
}

export default ReverseIP
