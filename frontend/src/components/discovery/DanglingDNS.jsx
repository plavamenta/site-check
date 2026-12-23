import ErrorNotice from '../shared/ErrorNotice'
import { STATUSES } from '../../hooks/useDanglingDNS'
const DNS_OBSERVATIONS = {
  nxdomain: 'NXDOMAIN',
  exists: 'Name exists (no further CNAME)',
  incomplete: 'Incomplete'
}

function ChainTable({ chain }) {
  if (!chain.length) return null
  return (
    <div className="dns-table-wrapper">
      <table className="subdomain-table">
        <thead>
          <tr><th>Hostname</th><th>CNAME target</th></tr>
        </thead>
        <tbody>
          {chain.map(hop => (
            <tr key={hop.hostname}>
              <td className="subdomain-name">{hop.hostname}</td>
              <td className="subdomain-name">{hop.target}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function AuditResult({ report }) {
  const [label, tone] = STATUSES[report.status]
  return (
    <>
      <p className="data-source">Checked hostname: {report.hostname}</p>
      <p role="status">
        <span className={'dns-status-badge ' + tone}>{label}</span>
      </p>
      {report.note && <p className="pending">{report.note}</p>}

      {report.cname_chain.length > 0 && (
        <>
          <h4>CNAME chain</h4>
          <ChainTable chain={report.cname_chain} />
        </>
      )}

      {report.resolvers.length > 0 && (
        <>
          <h4>DNS resolver observations</h4>
          <div className="dns-table-wrapper">
            <table className="subdomain-table">
              <thead>
                <tr><th>Resolver</th><th>Terminal name</th><th>Result</th></tr>
              </thead>
              <tbody>
                {report.resolvers.map(item => (
                  <tr key={item.resolver}>
                    <td>{item.resolver}</td>
                    <td className="subdomain-name">{item.terminal}</td>
                    <td>{item.error || DNS_OBSERVATIONS[item.status] || 'Unknown'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {report.status === 'inconclusive' && report.resolvers.map(item => (
            item.chain.length > 0 && (
              <details key={item.resolver}>
                <summary>{item.resolver} CNAME chain</summary>
                <ChainTable chain={item.chain} />
              </details>
            )
          ))}
        </>
      )}

      <p className="data-source">Source: DNS CNAME · Cloudflare and Google DNS · Complete results may be cached for up to 5 minutes.</p>
    </>
  )
}

export default function DanglingDNS({ audit }) {
  const { hostname, report, error, loading, changeHostname, checkHostname } = audit

  return (
    <>
      <p className="panel-description">
        Check a known hostname for a CNAME pointing to a nonexistent DNS name.
      </p>
      <form
        className="subdomain-controls"
        onSubmit={event => {
          event.preventDefault()
          checkHostname(hostname)
        }}
      >
        <input
          type="text"
          className="subdomain-search"
          aria-label="Hostname to check"
          placeholder="app.example.com"
          autoComplete="off"
          spellCheck={false}
          maxLength={254}
          value={hostname}
          disabled={loading}
          onChange={event => changeHostname(event.target.value)}
          required
        />
        <button
          type="submit"
          className="verify-button"
          disabled={loading || !hostname.trim()}
        >
          {loading ? 'Checking...' : 'Check hostname'}
        </button>
      </form>
      {loading && <p className="pending" role="status">Checking DNS CNAME chain...</p>}
      {error && <ErrorNotice message={error} />}
      {report && <AuditResult report={report} />}
      <p className="data-source">
        DNS-only review. Results do not confirm exploitability, service availability,
        ownership or whether a resource can be registered. No HTTP requests are made
        to the hostname or its CNAME targets.
      </p>
    </>
  )
}
