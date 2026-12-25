import DomainPanel from './DomainPanel'
import InfoGrid from './InfoGrid'

function NetworkInfrastructure({ data, loading, error }) {
  const hosting = data?.hosting
  const tlsSummary = data?.tls_summary

  function displayAddresses(version) {
    if (loading) return 'Checking...'
    if (error) return 'Unavailable'

    const addresses = version === 4 ? data?.ipv4 : data?.ipv6

    if (addresses?.length) return addresses.join('\n')
    const status = data?.dns_address_status?.[version === 4 ? 'ipv4' : 'ipv6']
    if (status === 'unavailable' || status === 'partial') {
      return 'Lookup incomplete — absence not established'
    }
    return status === 'no_data' ? 'No records found' : 'Not available'
  }

  function displayHosting(values) {
    if (loading) return 'Checking...'
    if (error) return 'Unavailable'
    if (!hosting) return 'Not checked'

    return values?.length
      ? values.join('\n')
      : 'Not available'
  }

  function displayTLSSummary() {

    if (loading) return 'Checking...'
    if (error) return 'Unavailable'
    if (!tlsSummary) return 'Not available'

    return [
      `${tlsSummary.valid} verified`,
      `${tlsSummary.invalid} verification failed`,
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

  return (
    <DomainPanel anchor="network-details" title="Network Infrastructure" accent="#84B8ED">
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

        <InfoGrid fields={infrastructureFields} />

      </div>
    </DomainPanel>
  )
}

export default NetworkInfrastructure
