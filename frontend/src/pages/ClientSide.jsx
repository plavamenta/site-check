import { useParams } from 'react-router'
import { useClientSideAnalysis, normalizeClientHostname } from '../hooks/useClientSideAnalysis'
import ClientSideResults from '../components/client-side/ClientSideResults'
import ErrorNotice from '../components/shared/ErrorNotice'
import '../styles/editorial-client-side.css'

function ReportStatus({ report }) {
  if (!report) return null

  const label = report.status === 'ok'
    ? 'Completed'
    : report.summary ? 'Partial analysis' : 'Analysis unavailable'
  const tone = report.status === 'ok' ? 'info' : 'review'

  return (
    <div className="client-report-status">
      <div className="client-status-line">
        <span className={'client-status client-' + tone}>{label}</span>
        {report.http_status != null && (
          <span className="data-source">HTTP {report.http_status}</span>
        )}
        {report.final_protocol && (
          <span className={'client-status client-' + (report.final_protocol === 'HTTP' ? 'warning' : 'info')}>
            {report.final_protocol}
          </span>
        )}
        {report.redirect_count > 0 && (
          <span className="data-source">Redirects: {report.redirect_count}</span>
        )}
      </div>

      {report.page_url && (
        <p className="client-url">Analyzed page: {report.page_url}</p>
      )}

      {report.https_downgrade && (
        <p className="data-source">Warning: an HTTPS redirect points to HTTP.</p>
      )}
      {report.note && <p className="data-source">{report.note}</p>}
      {report.truncated && !report.note && (
        <p className="data-source">Results are incomplete because a response limit was reached.</p>
      )}

      <ErrorNotice message={report.error} />
    </div>
  )
}

function ClientSideDashboard({ domain }) {
  const { report, loading, error, analyzePage } = useClientSideAnalysis(domain)

  return (
    <div className="client-side-page">
      <h2>Client-Side Analysis</h2>

      <section className="panel client-target">
        <div className="client-target-row">
          <div className="client-target-text">
            <h3>Inspect homepage</h3>
            <p className="client-url">{domain || 'Invalid hostname'}</p>
          </div>
          <button type="button" onClick={analyzePage} disabled={loading || !domain}>
            {loading ? 'Analyzing…' : 'Analyze page'}
          </button>
        </div>

        <p className="panel-description">
          HTTPS is preferred. HTTP is supported when HTTPS is unavailable. Static HTML inspection only. JavaScript is not executed and external resources are not fetched.
          Forms are never submitted.
        </p>

        <p className="data-source">Complete reports may be reused for up to 10 minutes.</p>

        {loading && (
          <p className="pending" role="status">
            Retrieving and analyzing the page…
          </p>
        )}

        <ErrorNotice message={error} />
        <ReportStatus report={report} />
      </section>

      <ClientSideResults report={report} />
    </div>
  )
}

export default function ClientSide() {
  const { domain } = useParams()

  const hostname = normalizeClientHostname(domain)
  return <ClientSideDashboard key={hostname} domain={hostname} />
}
