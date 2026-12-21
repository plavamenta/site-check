import DomainPanel from './DomainPanel'
import InfoGrid from './InfoGrid'
import { formatDateOnly } from '../../utils/formatters'

function DomainRegistration({ registration, loading, error }) {
  function displayRegistration(value) {
    if (loading) return 'Checking...'
    if (error || registration?.error) return 'Unavailable'
    return value ?? 'Not available'
  }

  function formatDate(value) {
    return formatDateOnly(value, {
      fallback: displayRegistration(null)
    })
  }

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

  const domainStatuses = registration?.domain_status || []

  return (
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

        <InfoGrid fields={registrationFields} />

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
  )
}

export default DomainRegistration
