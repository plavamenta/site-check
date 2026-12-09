const providers = [
  ['VirusTotal', 'Domain / URL'],
  ['AbuseIPDB', 'IP address'],
  ['URLhaus', 'Host'],
  ['Google Safe Browsing', 'URL'],
  ['urlscan.io', 'Domain / URL']
]

function summarize(report) {
  if (!report) return ['—', 'Not checked']
  if (report.status === 'no_data') return ['No report available', 'No data']
  if (report.status === 'rate_limited') return ['Quota reached', 'Rate limited']
  if (report.status !== 'ok') return ['Lookup failed', 'Error']
  const s = report.stats || {}
  const flagged = (s.malicious || 0) + (s.suspicious || 0)
  const evaluated = (s.harmless || 0) + (s.undetected || 0) + flagged
  return [
    flagged + ' / ' + report.total_engines + ' flagged',
    flagged > 0 ? 'Flagged' : evaluated > 0 ? 'No detections' : 'Inconclusive'
  ]
}


export default function IntelligenceSummary({ reports, pending, onOpen, abuse, abusePending, onAbuseOpen, urlhaus, urlhausPending, onURLhausOpen }) {
  return (
    <div className="dns-table-wrapper">
      <table>
        <thead><tr><th>Provider</th><th>Target</th><th>Result</th><th>Status</th></tr></thead>
        <tbody>
          {providers.flatMap(([name, target]) => {
            if (name === 'URLhaus') {
              const ok = urlhaus?.status === 'ok'
              const status = urlhausPending ? 'Checking' : !urlhaus ? 'Not checked' : urlhaus.status === 'no_data' ? 'No records' : urlhaus.status === 'rate_limited' ? 'Rate limited' : ok ? 'Listed' : 'Error'
              return <tr key={name}>
                <td><button type="button" className="rep-summary-link" onClick={onURLhausOpen}>{name}</button></td>
                <td>{urlhaus?.target || target}</td>
                <td>{urlhausPending ? 'Retrieving…' : ok ? (urlhaus.url_count ?? 'Unknown number of') + ' recorded URLs' : urlhaus?.status === 'no_data' ? 'No records found' : '—'}</td>
                <td>{status}</td>
              </tr>
            }
            if (name === 'AbuseIPDB') {
              const ok = abuse?.status === 'ok'
              const score = abuse?.abuse_confidence_score
              const status = abusePending ? 'Checking' : !abuse ? 'Not checked' : !ok ? (abuse.status === 'rate_limited' ? 'Rate limited' : abuse.status === 'no_data' ? 'No data' : 'Error') : abuse.total_reports > 0 ? 'Reports found' : abuse.total_reports === 0 ? 'No reports' : 'Unknown'
              return <tr key={name}>
                <td><button type="button" className="rep-summary-link" onClick={onAbuseOpen}>{name}</button></td>
                <td>{abuse?.ip || 'IP address'}</td>
                <td>{abusePending ? 'Retrieving…' : ok ? (typeof score === 'number' ? score + '% abuse confidence' : 'Score unavailable') : '—'}</td>
                <td>{status}</td>
              </tr>
            }
            const kinds = name === 'VirusTotal' ? ['domain', 'url'] : [null]
            return kinds.map(kind => {
              const [value, status] = summarize(kind ? reports[kind] : null)
              return (
                <tr key={name + (kind || '')}>
                  <td>{kind ? <button type="button" className="rep-summary-link" onClick={() => onOpen(kind)}>{name}</button> : name}</td>
                  <td>{kind ? (kind === 'domain' ? 'Domain' : 'URL') : target}</td>
                  <td>{kind && pending === kind ? 'Retrieving…' : value}</td>
                  <td>{kind && pending === kind ? 'Checking' : kind ? status : 'Not integrated'}</td>
                </tr>
              )
            })
          })}
        </tbody>
      </table>
    </div>
  )
}
