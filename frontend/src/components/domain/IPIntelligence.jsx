import DomainPanel from './DomainPanel'

function IPIntelligence({ data, loading }) {
  const hosting = data?.hosting
  const endpoints = data?.endpoints || []

  const hostingErrors = [
    ...new Set(
      (hosting?.ip_details || [])
        .map((item) => item.error)
        .filter(Boolean)
    )
  ]

  return (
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
  )
}

export default IPIntelligence
