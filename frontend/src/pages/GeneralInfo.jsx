import { useState, useEffect } from 'react'
import { useParams } from 'react-router'
import Subdomains from '../components/Subdomains'
import ReverseIP from '../components/ReverseIP'

function GeneralInfo() {
  const { domain } = useParams()
  const [result, setResult] = useState(null)

  useEffect(() => {
    const controller = new AbortController()

    async function fetchDomainInfo() {
      try {
        const response = await fetch(
          `/api/domain/${encodeURIComponent(domain)}`,
          { signal: controller.signal }
        )

        const data = await response.json()

        if (!response.ok) {
          throw new Error(
            data.detail || 'Domain lookup failed'
          )
        }

        setResult({ domain, data })

      } catch (err) {
        if (err.name !== 'AbortError') {
          setResult({ domain, error: err.message })
        }
      }
    }

    fetchDomainInfo()

    return () => controller.abort()

  }, [domain])

  const current = result?.domain === domain
    ? result
    : null

  const loading = !current
  const data = current?.data
  const error = current?.error

  const registration = data?.registration
  const ssl = data?.ssl
  const hosting = data?.hosting

  // SSL/TLS information

  function displaySSL(value) {
    if (loading) return 'Checking...'
    if (error) return 'Unavailable'

    return value ?? 'Not available'
  }

  function formatSSLDate(value) {
    if (!value) return displaySSL(null)

    const date = new Date(value)

    if (Number.isNaN(date.getTime())) {
      return 'Not available'
    }

    return date.toLocaleDateString('en-GB', {
      day: 'numeric',
      month: 'long',
      year: 'numeric',
      timeZone: 'UTC'
    })
  }

  // Domain registration information

  function displayRegistration(value) {
    if (loading) return 'Checking...'
    if (error || registration?.error) return 'Unavailable'

    return value ?? 'Not available'
  }

  function formatDate(value) {
    if (!value) return displayRegistration(null)

    const date = new Date(value)

    if (Number.isNaN(date.getTime())) {
      return displayRegistration(null)
    }

    return date.toLocaleDateString('en-GB', {
      day: 'numeric',
      month: 'long',
      year: 'numeric',
      timeZone: 'UTC'
    })
  }

  // DNS records

  function displayRecords(type) {
    if (loading) return 'Checking...'
    if (error) return 'Unavailable'

    if (data?.dns_errors?.[type]) {
      return 'Lookup failed'
    }

    return data?.dns_records?.[type]?.join('\n')
      || 'No records found'
  }

  // Hosting and IP intelligence

  function displayHosting(values) {
    if (loading) return 'Checking...'
    if (error) return 'Unavailable'
    if (!hosting) return 'Not checked'

    return values?.length
      ? values.join('\n')
      : 'Not available'
  }

  const hostingErrors = [
    ...new Set(
      (hosting?.ip_details || [])
        .map((item) => item.error)
        .filter(Boolean)
    )
  ]

  // Domain overview fields

  const fields = [
    {
      label: 'Registered Domain',
      value: displayRegistration(
        registration?.registered_domain
      )
    },
    {
      label: 'Registrar',
      value: displayRegistration(
        registration?.registrar
      )
    },
    {
      label: 'Domain Age',
      value: displayRegistration(
        registration?.domain_age != null
          ? `${registration.domain_age} years`
          : null
      )
    },
    {
      label: 'Registered On',
      value: formatDate(
        registration?.registration_date
      )
    },
    {
      label: 'Expires On',
      value: formatDate(
        registration?.expiration_date
      )
    },
    {
      label: 'Last Updated',
      value: formatDate(
        registration?.last_updated
      )
    },
    {
      label: 'IPv4 Addresses',
      value: displayRecords('A')
    },
    {
      label: 'IPv6 Addresses',
      value: displayRecords('AAAA')
    },
    {
      label: 'TLS Certificate',
      value: displaySSL(ssl?.status)
    },
    {
      label: 'Network Provider',
      value: displayHosting(hosting?.providers)
    },
    {
      label: 'IP Geolocation',
      value: displayHosting(hosting?.countries)
    },
    {
      label: 'Autonomous System (ASN)',
      value: displayHosting(hosting?.asns)
    }
  ]

  // Certificate fields

  const sslFields = [
    {
      label: 'Subject',
      value: displaySSL(ssl?.subject)
    },
    {
      label: 'Issuer',
      value: displaySSL(ssl?.issuer)
    },
    {
      label: 'Days Remaining',
      value: displaySSL(ssl?.days_remaining)
    },
    {
      label: 'Valid From',
      value: formatSSLDate(ssl?.valid_from)
    },
    {
      label: 'Valid Until',
      value: formatSSLDate(ssl?.expiration_date)
    },
    {
      label: 'Connected IP',
      value: displaySSL(ssl?.connected_ip)
    },
    {
      label: 'TLS Version',
      value: displaySSL(ssl?.tls_version)
    },
    {
      label: 'Cipher Suite',
      value: displaySSL(ssl?.cipher)
    },

    {
        label: 'Certificate Expired',
        value: displaySSL(
            ssl?.expired == null
            ? null
            : ssl.expired ? 'Yes' : 'No'
        )
    },
    {
    label: 'Self-Issued Certificate',
    value: displaySSL(
        ssl?.self_issued == null
        ? null
        : ssl.self_issued ? 'Yes' : 'No'
    )
    },
    {
    label: 'Certificate Serial Number',
    value: displaySSL(ssl?.serial_number)
    },
    {
    label: 'Verification Status',
    value: displaySSL(
        ssl?.valid == null
        ? null
        : ssl.valid ? 'Passed' : 'Failed'
    )
    },
    {
    label: 'Resolution Source',
    value: displaySSL(ssl?.resolution_source)
    }
  ]

  const domainStatuses = registration?.domain_status || []

  return (
    <div className="general-info">

      <h2>General Information</h2>

      {loading && (
        <p>Retrieving domain information...</p>
      )}

      {error && (
        <p className="error">{error}</p>
      )}

      {/* DOMAIN OVERVIEW */}

      <section className="panel">

        <h3>Domain Overview</h3>

        {registration?.error && (
          <p className="pending">
            Registration lookup: {registration.error}
          </p>
        )}

        <div className="info-grid">

          {fields.map((field) => (
            <div className="info-card" key={field.label}>
              <span>{field.label}</span>
              <strong>{field.value}</strong>
            </div>
          ))}

        </div>

      </section>

      {/* DOMAIN STATUS */}

      <section className="panel">

        <div className="section-heading">

          <h3>Domain Status</h3>

          {domainStatuses.length > 0 && (
            <span className="status-count">
              {domainStatuses.length} status codes
            </span>
          )}

        </div>

        <p className="panel-description">
          Registration restrictions and domain lifecycle status
        </p>

        {domainStatuses.length > 0 ? (

          <div className="domain-status-grid">

            {domainStatuses.map((status) => (
              <div
                className="domain-status-item"
                key={status}
              >
                <span className="status-dot"></span>
                {status}
              </div>
            ))}

          </div>

        ) : (

          <p className="pending">
            {displayRegistration(null)}
          </p>

        )}

      </section>

      {/* IP INTELLIGENCE */}

      <section className="panel">

        <div className="section-heading">

          <h3>IP Intelligence</h3>

          {hosting && (
            <span className="status-count">
              {hosting.checked_ips} / {hosting.total_ips} IPs queried
            </span>
          )}

        </div>

        <p className="panel-description">
          Network ownership and estimated geographic
          location of resolved IP addresses.
        </p>

        {hostingErrors.map((message) => (
          <p className="pending" key={message}>
            IP intelligence: {message}
          </p>
        ))}

        {hosting?.truncated && (
          <p className="pending">
            Results are limited to the first 8 IP addresses.
          </p>
        )}

        {hosting?.ip_details?.length > 0 ? (

          <div className="dns-table-wrapper">

            <table className="ip-table">

              <thead>
                <tr>
                  <th>IP Address</th>
                  <th>ASN</th>
                  <th>Network Provider</th>
                  <th>Country</th>
                  <th>Continent</th>
                  <th>Network Domain</th>
                </tr>
              </thead>

              <tbody>

                {hosting.ip_details.map((item) => (
                  <tr key={item.ip}>

                    <td className="ip-address">
                      {item.ip}
                    </td>

                    {item.error ? (

                      <td colSpan={5} className="pending">
                        {item.error}
                      </td>

                    ) : (

                      <>
                        <td>
                          {item.asn ?? 'N/A'}
                        </td>

                        <td>
                          {item.provider ?? 'N/A'}
                        </td>

                        <td>
                          {item.country ?? 'N/A'}
                        </td>

                        <td>
                          {item.continent ?? 'N/A'}
                        </td>

                        <td>
                          {item.network_domain ?? 'N/A'}
                        </td>
                      </>

                    )}

                  </tr>
                ))}

              </tbody>

            </table>

          </div>

        ) : (

          <p className="pending">
            {loading
              ? 'Checking...'
              : 'No IP intelligence available'}
          </p>

        )}

        {hosting && (
          <p className="data-source">
            Source: {hosting.source || 'IPinfo Lite'}
          </p>
        )}

      </section>

      {/* SSL/TLS CERTIFICATE */}

      <section className="panel">

        <div className="section-heading">

          <h3>SSL/TLS Certificate</h3>

          <span className={`ssl-badge ${
            ssl?.valid === true
              ? 'ssl-valid'
              : ssl?.valid === false
                ? 'ssl-invalid'
                : 'ssl-unknown'
          }`}>
            {displaySSL(ssl?.status)}
          </span>

        </div>

        {ssl?.error && (
          <p className="pending">
            {ssl.error}
          </p>
        )}

        <div className="info-grid">

          {sslFields.map((field) => (
            <div className="info-card" key={field.label}>
              <span>{field.label}</span>
              <strong>{field.value}</strong>
            </div>
          ))}

        </div>

        <h4>Subject Alternative Names (SANs)</h4>

        {ssl?.alternative_names?.length > 0 ? (

          <div className="san-list">

            {ssl.alternative_names.map((name) => (
              <span className="san-item" key={name}>
                {name}
              </span>
            ))}

          </div>

        ) : (

          <p className="pending">
            {loading
              ? 'Checking...'
              : 'No SAN data available'}
          </p>

        )}

        {/* CERTIFICATE FINGERPRINT */}

         <h4>Certificate SHA-256 Fingerprint</h4>

            <div className="certificate-fingerprint">
            {displaySSL(ssl?.fingerprint_sha256)}
            </div>

            {ssl?.metadata_verified === false && (
            <p className="pending">
                Certificate details were retrieved through
                an unverified diagnostic connection.
            </p>
            )}

            {ssl?.metadata_error && (
            <p className="pending">
                {ssl.metadata_error}
            </p>
            )}

      </section>

      {/* DNS RECORDS */}

      <section className="panel">

        <h3>DNS Records</h3>

        <div className="dns-table-wrapper">

          <table className="dns-table">

            <thead>
              <tr>
                <th>Type</th>
                <th>Value</th>
              </tr>
            </thead>

            <tbody>

              {[
                'A',
                'AAAA',
                'MX',
                'NS',
                'TXT',
                'CNAME',
                'SOA'
              ].map((type) => (
                <tr key={type}>
                  <td>{type}</td>
                  <td>{displayRecords(type)}</td>
                </tr>
              ))}

            </tbody>

          </table>

        </div>

      </section>

      {/* SUBDOMAIN DISCOVERY */}

      <Subdomains
        key={`subdomains-${domain}`}
        domain={domain}
      />

      {/* REVERSE IP LOOKUP */}

      <ReverseIP
        key={domain}
        addresses={[
          ...(data?.ipv4 || []),
          ...(data?.ipv6 || [])
        ]}
      />

    </div>
  )
}

export default GeneralInfo
