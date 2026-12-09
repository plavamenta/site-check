const providers = [
  ['VirusTotal', 'Domain / URL'],
  ['AbuseIPDB', 'IP address'],
  ['URLhaus', 'Host'],
  ['urlscan.io', 'Host']
]

function summarize(report) {

  if (!report) {
    return ['—', 'Not checked']
  }

  if (report.status === 'no_data') {
    return ['No report available', 'No data']
  }

  if (report.status === 'rate_limited') {
    return ['Quota reached', 'Rate limited']
  }

  if (report.status !== 'ok') {
    return ['Lookup failed', 'Error']
  }

  const s = report.stats || {}

  const flagged =
    (s.malicious || 0) +
    (s.suspicious || 0)

  const evaluated =
    (s.harmless || 0) +
    (s.undetected || 0) +
    flagged

  return [
    flagged + ' / ' + report.total_engines + ' flagged',

    flagged > 0
      ? 'Flagged'
      : evaluated > 0
        ? 'No detections'
        : 'Inconclusive'
  ]
}


export default function IntelligenceSummary({

  reports,
  pending,
  onOpen,

  abuse,
  abusePending,
  onAbuseOpen,

  urlhaus,
  urlhausPending,
  onURLhausOpen,

  urlscan,
  urlscanPending,
  onURLScanOpen

}) {

  return (

    <div className="dns-table-wrapper">

      <table>

        <thead>
          <tr>
            <th>Provider</th>
            <th>Target</th>
            <th>Result</th>
            <th>Status</th>
          </tr>
        </thead>

        <tbody>

          {providers.flatMap(([name, target]) => {

            // URLSCAN.IO

            if (name === 'urlscan.io') {

              const ok = urlscan?.status === 'ok'
              const count = urlscan?.total_scans

              const status = urlscanPending
                ? 'Checking'
                : !urlscan
                  ? 'Not checked'
                  : urlscan.status === 'no_data'
                    ? 'No scans'
                    : urlscan.status === 'rate_limited'
                      ? 'Rate limited'
                      : !ok
                        ? 'Error'
                        : urlscan.malicious_count > 0
                          ? 'Flagged scans'
                          : 'Historical scans'

              return (

                <tr
                  key={name}
                  className="summary-urlscan"
                >

                  <td>
                    <button
                      type="button"
                      className="rep-summary-link"
                      onClick={onURLScanOpen}
                    >
                      {name}
                    </button>
                  </td>

                  <td>
                    {urlscan?.target || target}
                  </td>

                  <td>
                    <span className={
                      !urlscanPending && ok
                        ? 'summary-result'
                        : ''
                    }>

                      {urlscanPending
                        ? 'Retrieving…'
                        : ok
                          ? (
                              count == null
                                ? 'Count unavailable'
                                : count +
                                  (urlscan.total_capped ? '+' : '') +
                                  ' scans'
                            ) +
                            (
                              urlscan.malicious_count > 0
                                ? ' · ' +
                                  urlscan.malicious_count +
                                  ' flagged (returned)'
                                : ''
                            )
                          : urlscan?.status === 'no_data'
                            ? 'No scans found'
                            : '—'}

                    </span>
                  </td>

                  <td>{status}</td>

                </tr>

              )
            }


            // URLHAUS

            if (name === 'URLhaus') {

              const ok = urlhaus?.status === 'ok'

              const status = urlhausPending
                ? 'Checking'
                : !urlhaus
                  ? 'Not checked'
                  : urlhaus.status === 'no_data'
                    ? 'No records'
                    : urlhaus.status === 'rate_limited'
                      ? 'Rate limited'
                      : ok
                        ? 'Listed'
                        : 'Error'

              return (

                <tr
                  key={name}
                  className="summary-urlhaus"
                >

                  <td>
                    <button
                      type="button"
                      className="rep-summary-link"
                      onClick={onURLhausOpen}
                    >
                      {name}
                    </button>
                  </td>

                  <td>
                    {urlhaus?.target || target}
                  </td>

                  <td>
                    <span className={
                      !urlhausPending && ok
                        ? 'summary-result'
                        : ''
                    }>

                      {urlhausPending
                        ? 'Retrieving…'
                        : ok
                          ? (urlhaus.url_count ??
                            'Unknown number of') +
                            ' recorded URLs'
                          : urlhaus?.status === 'no_data'
                            ? 'No records found'
                            : '—'}

                    </span>
                  </td>

                  <td>{status}</td>

                </tr>

              )
            }


            // ABUSEIPDB

            if (name === 'AbuseIPDB') {

              const ok = abuse?.status === 'ok'

              const score =
                abuse?.abuse_confidence_score

              const status = abusePending
                ? 'Checking'
                : !abuse
                  ? 'Not checked'
                  : !ok
                    ? (
                        abuse.status === 'rate_limited'
                          ? 'Rate limited'
                          : abuse.status === 'no_data'
                            ? 'No data'
                            : 'Error'
                      )
                    : abuse.total_reports > 0
                      ? 'Reports found'
                      : abuse.total_reports === 0
                        ? 'No reports'
                        : 'Unknown'

              return (

                <tr
                  key={name}
                  className="summary-abuseipdb"
                >

                  <td>
                    <button
                      type="button"
                      className="rep-summary-link"
                      onClick={onAbuseOpen}
                    >
                      {name}
                    </button>
                  </td>

                  <td>
                    {abuse?.ip || 'IP address'}
                  </td>

                  <td>
                    <span className={
                      !abusePending && ok
                        ? 'summary-result'
                        : ''
                    }>

                      {abusePending
                        ? 'Retrieving…'
                        : ok
                          ? (
                              typeof score === 'number'
                                ? score + '% abuse confidence'
                                : 'Score unavailable'
                            )
                          : '—'}

                    </span>
                  </td>

                  <td>{status}</td>

                </tr>

              )
            }


            // VIRUSTOTAL

            const kinds = name === 'VirusTotal'
              ? ['domain', 'url']
              : [null]

            return kinds.map(kind => {

              const report = kind
                ? reports[kind]
                : null

              const [value, status] =
                summarize(report)

              const checking =
                kind && pending === kind

              const ok =
                report?.status === 'ok'

              return (

                <tr
                  key={name + (kind || '')}
                  className="summary-virustotal"
                >

                  <td>

                    {kind ? (

                      <button
                        type="button"
                        className="rep-summary-link"
                        onClick={() => onOpen(kind)}
                      >
                        {name}
                      </button>

                    ) : name}

                  </td>

                  <td>

                    {kind
                      ? (
                          kind === 'domain'
                            ? 'Domain'
                            : 'URL'
                        )
                      : target}

                  </td>

                  <td>
                    <span className={
                      !checking && ok
                        ? 'summary-result'
                        : ''
                    }>

                      {checking
                        ? 'Retrieving…'
                        : value}

                    </span>
                  </td>

                  <td>

                    {checking
                      ? 'Checking'
                      : kind
                        ? status
                        : 'Not integrated'}

                  </td>

                </tr>

              )
            })

          })}

        </tbody>

      </table>

    </div>

  )
}