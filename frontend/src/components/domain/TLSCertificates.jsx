import { useState } from 'react'
import DomainPanel from './DomainPanel'
import InfoGrid from './InfoGrid'
import { formatDateOnly } from '../../utils/formatters'

function getTLSStatus(ssl) {
  if (!ssl) return null
  if (ssl.valid === true) return 'Verified'
  if (ssl.valid === false) {
    return ssl.verification_reason || 'Verification failed'
  }
  return ssl.status || 'Not checked'
}

function TLSCertificates({ domain, endpoints, loading, error }) {
  const [selectedIP, setSelectedIP] = useState(null)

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
  const certificateReceived =
    ssl?.certificate_present ??
    (ssl?.fingerprint_sha256 ? true : null)

  function displaySSL(value) {
    if (loading) return 'Checking...'
    if (error) return 'Unavailable'
    return value ?? 'Not available'
  }

  function formatSSLDate(value) {
    return formatDateOnly(value, {
      fallback: displaySSL(null),
      invalidFallback: 'Not available'
    })
  }

  const sslFields = [
    {
      label: 'Certificate Received',
      value: displaySSL(
        certificateReceived === true
          ? 'Yes'
          : certificateReceived === false
            ? 'No'
            : 'Not confirmed'
      )
    },
    { label: 'Subject', value: displaySSL(ssl?.subject) },
    { label: 'Issuer', value: displaySSL(ssl?.issuer) },
    { label: 'Days Remaining', value: displaySSL(ssl?.days_remaining) },
    { label: 'Valid From', value: formatSSLDate(ssl?.valid_from) },
    { label: 'Valid Until', value: formatSSLDate(ssl?.expiration_date) },
    { label: 'Connected IP', value: displaySSL(ssl?.connected_ip) },
    { label: 'TLS Version', value: displaySSL(ssl?.tls_version) },
    { label: 'Cipher Suite', value: displaySSL(ssl?.cipher) },
    {
      label: 'Certificate Expired',
      value: displaySSL(
        ssl?.expired == null ? null : ssl.expired ? 'Yes' : 'No'
      )
    },
    {
      label: 'Self-Issued Certificate',
      value: displaySSL(
        ssl?.self_issued == null ? null : ssl.self_issued ? 'Yes' : 'No'
      )
    },
    {
      label: 'Certificate Serial Number',
      value: displaySSL(ssl?.serial_number)
    },
    {
      label: 'Verification Status',
      value: displaySSL(
        ssl?.valid == null ? null : ssl.valid ? 'Passed' : 'Failed'
      )
    },
    {
      label: 'Resolution Sources',
      value: displaySSL(currentEndpoint?.sources?.join('\n'))
    }
  ]

  return (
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
            {displaySSL(getTLSStatus(ssl))}
          </span>
        </div>

        {endpoints.length > 0 && (
          <div className="tls-ip-selector">
            <label htmlFor="tls-address">Select IP address</label>
            <select
              id="tls-address"
              className="dns-resolver-select"
              value={currentEndpoint?.ip || ''}
              onChange={e => setSelectedIP({ domain, ip: e.target.value })}
            >
              {endpoints.map(item => (
                <option key={item.ip} value={item.ip}>
                  {item.ip} — {getTLSStatus(item.ssl) || 'Not checked'}
                </option>
              ))}
            </select>

            <div className="resolver-source-list">
              {currentEndpoint?.sources?.map(source => (
                <span className="resolver-source-tag" key={source}>
                  {source}
                </span>
              ))}
            </div>
          </div>
        )}

        {ssl?.error && (
          <p className="pending">
            {ssl.valid === false ? 'Verification failed: ' : ''}
            {ssl.error}
            {ssl.verification_code != null
              ? ` (code ${ssl.verification_code})`
              : ''}
          </p>
        )}

        {ssl?.verification_reason === 'Issuer chain not verified' && (
          <p className="pending">
            The backend could not establish a trusted issuer chain.
            An intermediate certificate may be missing, or the
            required issuer may not be available in the local trust store.
          </p>
        )}

        <InfoGrid fields={sslFields} />

        <h4>Subject Alternative Names (SANs)</h4>

        {ssl?.alternative_names?.length > 0 ? (
          <div className="san-list">
            {ssl.alternative_names.map(name => (
              <span className="san-item" key={name}>
                {name}
              </span>
            ))}
          </div>
        ) : (
          <p className="pending">
            {loading ? 'Checking...' : 'No SAN data available'}
          </p>
        )}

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
          <p className="pending">{ssl.metadata_error}</p>
        )}
      </div>
    </DomainPanel>
  )
}

export default TLSCertificates
