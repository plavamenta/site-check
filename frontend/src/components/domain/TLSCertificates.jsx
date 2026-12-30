import { useState } from 'react'
import DomainPanel from './DomainPanel'
import InfoGrid from './InfoGrid'
import ExpirationBadge from './ExpirationBadge'
import { endpointExpirySummary, certificateExpirationStatus } from '../../utils/expiration'
import { formatDateOnly } from '../../utils/formatters'

function getTLSStatus(ssl) {
  if (!ssl) return null
  if (ssl.valid === true) return 'Verified'
  if (ssl.valid === false) {
    return ssl.verification_reason || 'Verification failed'
  }
  return ssl.status || 'Not checked'
}

function TLSCertificates({ domain, endpoints, loading, error, checkedAt }) {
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

  const now = Date.parse(checkedAt)
  const expirySummary = endpointExpirySummary(error ? [] : endpoints, now)
  const selectedExpiry = certificateExpirationStatus(currentEndpoint?.ssl?.valid_from, error ? null : currentEndpoint?.ssl?.expiration_date, now)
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
    { label: 'Days Remaining', value: displaySSL(selectedExpiry.days) },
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
    <DomainPanel anchor="domain-tls" title="SSL/TLS Certificates" accent="#F9D66D"
      indicator={!loading && <ExpirationBadge status={expirySummary.status}
        count={expirySummary.count || null} />}>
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
          {!loading && <ExpirationBadge {...selectedExpiry} />}
        </div>

        <p className="data-source">Expiry warning: last 20% of certificate validity (up to 30 days). Critical: last 5% (up to 7 days). If the validity start date is unavailable, the 30/7-day thresholds apply.</p>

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

        {expirySummary.entries.length > 1 && (
          <details className="history-expiry-details">
            <summary>Expiration by endpoint ({expirySummary.entries.length})</summary>
            <ul className="history-expiry-list">
              {expirySummary.entries.map(item => <li key={item.ip}>
                <span>{item.ip}</span><ExpirationBadge {...item} />
              </li>)}
            </ul>
          </details>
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
