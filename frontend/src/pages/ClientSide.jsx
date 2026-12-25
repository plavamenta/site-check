import { useParams } from 'react-router'
import { useClientSideAnalysis, normalizeClientHostname } from '../hooks/useClientSideAnalysis'
import ClientSideResults from '../components/client-side/ClientSideResults'
import ErrorNotice from '../components/shared/ErrorNotice'
import APIOutcomeNotice from '../components/shared/APIOutcomeNotice'
import TargetURLPanel from '../components/shared/TargetURLPanel'
import '../styles/editorial-client-side.css'

function ReportStatus({ report }) {
  if (!report) return null

  const label = report.status === 'ok'
    ? 'Completed'
    : report.summary ? 'Partial analysis' : 'Analysis unavailable'
  const tone = report.status === 'ok' ? 'info' : 'review'
  const failureStages = { target: 'Target validation', robots: 'Robots policy check', page: 'HTML retrieval',
    redirect: 'Redirect handling', html: 'HTML parsing', worker: 'Analysis worker' }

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
      {!report.summary && report.failure_stage && <p className="data-source">
        Failed during: {failureStages[report.failure_stage] || report.failure_stage}
        {report.last_attempted_url && <> · Target: <span className="client-url">{report.last_attempted_url}</span></>}
      </p>}

      {report.https_downgrade && (
        <p className="data-source">Warning: an HTTPS redirect points to HTTP.</p>
      )}
      {report.note && <p className="data-source">{report.note}</p>}
      {report.truncated && !report.note && (
        <p className="data-source">Results are incomplete because a response limit was reached.</p>
      )}

      <APIOutcomeNotice report={report} />
      {!report.api?.error && <ErrorNotice message={report.error} />}
    </div>
  )
}

function ClientSideDashboard({ domain }) {
  const { report, loading, error, targetURL, changeTarget, analyzePage } = useClientSideAnalysis(domain)

  return (
    <div className="client-side-page">

      <TargetURLPanel
        targetURL={targetURL}
        onTargetChange={changeTarget}
        loading={loading}
        error={error}
        onCheck={analyzePage}
        inputType="text"
        scopeNotice="Static HTML analysis of the selected page. JavaScript is not executed, external resources are not fetched and forms are never submitted."
      >
        <p className="data-source">
          HTTP and HTTPS are supported. Complete reports may be reused for up to 10 minutes.
        </p>

        {loading && (
          <p className="pending" role="status">
            Retrieving and analyzing the page…
          </p>
        )}
        <ReportStatus report={report} />
      </TargetURLPanel>

      <ClientSideResults report={report} />
    </div>
  )
}

export default function ClientSide() {
  const { domain } = useParams()

  const hostname = normalizeClientHostname(domain)
  return <ClientSideDashboard key={hostname} domain={hostname} />
}
