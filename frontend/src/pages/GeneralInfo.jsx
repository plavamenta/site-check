import { useState, useEffect } from 'react'
import { useParams } from 'react-router'

import DNSRecords from '../components/domain/DNSRecords'
import DNSSecurity from '../components/domain/DNSSecurity'
import IPPrivacy from '../components/domain/IPPrivacy'
import DomainPanel from '../components/domain/DomainPanel'

import '../styles/editorial-domain.css'

function GeneralInfo() {
  const { domain } = useParams()
  const [result, setResult] = useState(null)
  const [selectedIP, setSelectedIP] = useState(null)


useEffect(() => {

  const controller = new AbortController()

  async function fetchDomainInfo() {

    try {

      const response = await fetch(
       `/api/domain/${encodeURIComponent(domain)}`,
       { signal: controller.signal }
      )

      const contentType =
        response.headers.get('content-type') || ''

      if (!contentType.includes('application/json')) {

        throw new Error(
          `Backend returned HTTP ${response.status}`
        )

      }

      const data = await response.json()

      if (!response.ok) {

        throw new Error(
          typeof data.detail === 'string'
            ? data.detail
            : 'Domain lookup failed'
        )

      }

      if (!controller.signal.aborted) {
        setResult({
          domain,
          data
        })
      }

    } catch (err) {

      if (!controller.signal.aborted && err.name !== 'AbortError') {

        setResult({
          domain,
          error: err.message
      })

      }

    }

  }

  fetchDomainInfo()

  return () => controller.abort()

}, [domain])


  const current =
    result?.domain === domain 
      ? result
      : null
  const loading = !current
  const data = current?.data
  const error = current?.error

  
  const registration = data?.registration
  const hosting = data?.hosting

  const endpoints = data?.endpoints || []

  const tlsSummary = data?.tls_summary

  const currentEndpoint =
    endpoints.find(
     (item) => selectedIP?.domain === domain &&
       item.ip === selectedIP?.ip
    )
    || endpoints.find(
      (item) => item.ssl?.valid === true
    )
    || endpoints.find((item) => item.ssl?.status === 'Invalid')
    || endpoints.find((item) => item.ssl?.status === 'Unavailable')
    || endpoints[0]

  const ssl = currentEndpoint?.ssl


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

  function displayAddresses(version) {
  if (loading) return 'Checking...'
  if (error) return 'Unavailable'

  const addresses = version === 4
    ? data?.ipv4
    : data?.ipv6

  return addresses?.length
    ? addresses.join('\n')
    : 'No records found'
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


const registrationFields = [
  {
    label: 'Registered Domain',
    value: registration?.registered_domain
      || displayRegistration(null)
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
  }
]


function displayTLSSummary() {

  if (loading) return 'Checking...'
  if (error) return 'Unavailable'
  if (!tlsSummary) return 'Not available'

  return [
    `${tlsSummary.valid} valid`,
    `${tlsSummary.invalid} invalid`,
    `${tlsSummary.unavailable} unavailable`,
    `${tlsSummary.not_checked} not checked`,
    `${tlsSummary.blocked} blocked`
  ].join('\n')
}


const infrastructureFields = [
  {
    label: 'IPv4 Addresses',
    value: displayAddresses(4)
  },
  {
    label: 'IPv6 Addresses',
    value: displayAddresses(6)
  },
  {
    label: 'DNS Sources',
    value: loading
      ? 'Checking...'
      : error
        ? 'Unavailable'
        : 'Multi-resolver'
  },
  {
    label: 'Network Providers',
    value: displayHosting(
      hosting?.providers
    )
  },
  {
    label: 'IP Geolocation',
    value: displayHosting(
      hosting?.countries
    )
  },
  {
    label: 'Autonomous Systems (ASN)',
    value: displayHosting(
      hosting?.asns
    )
  },
  {
    label: 'Discovered IP Addresses',
    value: data?.total_ips ?? '—'
  },
  {
    label: 'Analyzed IP Addresses',
    value: data
      ? `${data.analyzed_ips} / ${data.total_ips}`
      : '—'
  },
  {
    label: 'TLS Results',
    value: displayTLSSummary()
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
    label: 'Resolution Sources',
    value: displaySSL(currentEndpoint?.sources?.join('\n'))
    }
  ]

  const domainStatuses = registration?.domain_status || []

  return (
    <div className="general-info">

      <h2>Domain Intelligence</h2>

      {loading && (
        <p>Retrieving domain information...</p>
      )}

      {error && (
        <p className="error">{error}</p>
      )}


{/* DOMAIN REGISTRATION */}

<DomainPanel title="Domain Registration" accent="#66D9C7">
<div className="domain-inner-content">

  <div className="section-heading">
    

    <span className="status-count">
      {loading
        ? 'Checking...'
        : registration?.registration_source || 'Unavailable'}
    </span>
  </div>

  {registration?.error && (
    <p className="pending">
      Registration lookup: {registration.error}
    </p>
  )}

  <div className="info-grid">

    {registrationFields.map((field) => (
      <div
        className="info-card"
        key={field.label}
      >
        <span>{field.label}</span>
        <strong>{field.value}</strong>
      </div>
    ))}

  </div>

  {/* DOMAIN STATUS — within registration */}

  <h4>Domain Status</h4>

  <p className="panel-description">
    Registration restrictions and domain lifecycle status
  </p>

  {domainStatuses.length > 0 ? (
    <div className="resolver-source-list">
      {domainStatuses.map((status) => (
        <span
          className="resolver-source-tag"
          key={status}
        >
          {status}
        </span>
      ))}
    </div>
  ) : (
    <p className="pending">
      {displayRegistration(null)}
    </p>
  )}

</div>
</DomainPanel>


{/* NETWORK INFRASTRUCTURE */}

<DomainPanel title="Network Infrastructure" accent="#84B8ED">
<div className="domain-inner-content">

  <div className="section-heading">

    

    <span className="dns-source-badge">
      Multi-resolver
    </span>

  </div>

  <p className="panel-description">
    Combined infrastructure results from
    multiple DNS resolution sources.
  </p>

  {data?.truncated && (
    <p className="pending">
      Detailed hosting and TLS analysis
      is limited to {data.analysis_limit} public IP addresses.
    </p>
  )}

  <div className="info-grid">

    {infrastructureFields.map((field) => (
      <div
        className="info-card"
        key={field.label}
      >
        <span>{field.label}</span>
        <strong>{field.value}</strong>
      </div>
    ))}

  </div>

</div>
</DomainPanel>


{/* IP INTELLIGENCE */}

<DomainPanel title="IP Intelligence" accent="#E8AE81">
<div className="domain-inner-content">

  <div className="section-heading">

    

    {data && (
      <span className="status-count">
        {data.total_ips} unique IPs
      </span>
    )}

  </div>

  <p className="panel-description">
    Network ownership, estimated location,
    resolution sources and TLS status
    for each discovered IP address.
  </p>

  {hostingErrors.map((message) => (
    <p className="pending" key={message}>
      IP intelligence: {message}
    </p>
  ))}

  {endpoints.length > 0 ? (

    <div className="dns-table-wrapper">

      <table className="ip-table">

        <thead>
          <tr>
            <th>IP Address</th>
            <th>DNS Sources</th>
            <th>Provider</th>
            <th>ASN</th>
            <th>Country</th>
            <th>TLS Status</th>
          </tr>
        </thead>

        <tbody>

          {endpoints.map((item) => (

            <tr key={item.ip}>

              <td className="ip-address">
                {item.ip}
              </td>

              <td>
                <div className="resolver-source-list">

                  {item.sources.map((source) => (
                    <span
                      className="resolver-source-tag"
                      key={source}
                    >
                      {source}
                    </span>
                  ))}

                </div>
              </td>

              <td>
                {item.hosting?.provider
                  || (item.hosting ? 'Not available' : 'Not checked')}
              </td>

              <td>
                {item.hosting?.asn
                  || (item.hosting ? 'Not available' : 'Not checked')}
              </td>

              <td>
                {item.hosting?.country
                  || (item.hosting ? 'Not available' : 'Not checked')}
              </td>

              <td>

                <span className={`ssl-badge ${
                  item.ssl?.valid === true
                    ? 'ssl-valid'
                    : item.ssl?.valid === false
                      ? 'ssl-invalid'
                      : 'ssl-unknown'
                }`}>

                  {item.ssl?.status || 'Not checked'}

                </span>

              </td>

            </tr>

          ))}

        </tbody>

      </table>

    </div>

  ) : (

    <p className="pending">
      {loading
        ? 'Analyzing infrastructure...'
        : 'No IP addresses available'}
    </p>

  )}

  <p className="data-source">
    Sources: DNS resolvers, IPinfo Lite
    and individual TLS handshakes.
  </p>

</div>
</DomainPanel>

{/* NETWORK PRIVACY */}

<DomainPanel title="Network Privacy & Proxy Detection" accent="#C597D5" nested>
  <IPPrivacy
  key={domain}
  addresses={data?.public_addresses || []}
/>
</DomainPanel>


      {/* SSL/TLS CERTIFICATE */}

      <DomainPanel title="SSL/TLS Certificates" accent="#F9D66D">
<div className="domain-inner-content">

        <div className="section-heading">

          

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

        {endpoints.length > 0 && (
          <div className="tls-ip-selector">
            <label htmlFor="tls-address">Select IP address</label>
            <select
              id="tls-address"
              className="dns-resolver-select"
              value={currentEndpoint?.ip || ''}
              onChange={(e) =>
                setSelectedIP({ domain, ip: e.target.value })
              }
            >
              {endpoints.map((item) => (
                <option key={item.ip} value={item.ip}>
                  {item.ip} — {item.ssl?.status || 'Not checked'}
                </option>
              ))}
            </select>

            <div className="resolver-source-list">
              {currentEndpoint?.sources?.map((source) => (
                <span className="resolver-source-tag" key={source}>
                  {source}
                </span>
              ))}
            </div>
          </div>
        )}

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

      </div>
</DomainPanel>


{/* DNS RECORDS */}

<DomainPanel title="DNS Records" accent="#91C995" nested>
  <DNSRecords
  key={`dns-records-${domain}`}
  domain={domain}
/>
</DomainPanel>

{/* DNS SECURITY */}

<DomainPanel title="DNS Security" accent="#F38C9B" nested>
  <DNSSecurity
  key={`dns-security-${domain}`}
  domain={domain}
/>
</DomainPanel>

    </div>
  )
}

export default GeneralInfo
