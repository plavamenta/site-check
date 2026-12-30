import StatusMark from '../components/shared/StatusMark'
import { reportStatus } from '../utils/analysisStatus'
import CheckAllProvider from '../context/CheckAllProvider'
import { useCheckAll, useCheckAllStep } from '../hooks/useCheckAll'
import { useWebSectionCheck } from '../hooks/useAnalysisStatus'
import AnalysisState from '../components/shared/AnalysisState'
import { useParams } from 'react-router'
import { useClientSideAnalysis, normalizeClientHostname } from '../hooks/useClientSideAnalysis'
import ClientSideResults from '../components/client-side/ClientSideResults'
import ResourceIntelligence from '../components/client-side/ResourceIntelligence'
import ErrorNotice from '../components/shared/ErrorNotice'
import APIOutcomeNotice from '../components/shared/APIOutcomeNotice'
import TargetURLPanel from '../components/shared/TargetURLPanel'

function ReportStatus({ report }) {
  if (!report) return null

  const failureStages = { target: 'Target validation', robots: 'Robots policy check', page: 'HTML retrieval',
    redirect: 'Redirect handling', html: 'HTML parsing', worker: 'Analysis worker' }

  return (
    <div className="client-report-status">
      <div className="client-status-line">
        <StatusMark status={reportStatus(report)} cached={report.api?.cached}/>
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
  const { report, loading, error, failure, targetURL, changeTarget, analyzePage } = useClientSideAnalysis(domain)

  const batch = useCheckAll()
  useCheckAllStep('html', () => analyzePage(), { retry: () => analyzePage(true), busy: loading })
  useWebSectionCheck('client-side', 'html', report, { loading, error, failure, target: report?.api?.target || targetURL })
  useWebSectionCheck('client-side', 'dependencies', report, { loading, error, failure, target: report?.api?.target || targetURL })
  useWebSectionCheck('client-side', 'resources', report, { loading, error, failure, target: report?.api?.target || targetURL })
  useWebSectionCheck('client-side', 'forms', report, { loading, error, failure, target: report?.api?.target || targetURL })
  useWebSectionCheck('client-side', 'iframes', report, { loading, error, failure, target: report?.api?.target || targetURL })
  useWebSectionCheck('client-side', 'websockets', report, { loading, error, failure, target: report?.api?.target || targetURL })
  useWebSectionCheck('client-side', 'tracking', report, { loading, error, failure, target: report?.api?.target || targetURL })
  useWebSectionCheck('client-side', 'redirects', report, { loading, error, failure, target: report?.api?.target || targetURL })
  return (
    <div className="client-side-page">

      <TargetURLPanel domain={domain} tab="client-side"
        targetURL={targetURL}
        onTargetChange={value => { batch?.resetSummary(); changeTarget(value) }}
        loading={loading || batch?.running}
        error={error}
        onCheck={analyzePage}
        inputType="text"
      >

        {loading && (
          <AnalysisState kind="loading" progress>Retrieving and analyzing the page…</AnalysisState>
        )}
        {report && (report.status !== 'ok' || report.https_downgrade || report.truncated) && (
          <ReportStatus report={report} />
        )}
      </TargetURLPanel>

      <ClientSideResults report={report} domain={domain} />
      <ResourceIntelligence key={domain + targetURL} domain={domain} targetURL={targetURL} clientReport={report}/>
    </div>
  )
}

export default function ClientSide() {
  const { domain } = useParams()

  const hostname = normalizeClientHostname(domain)
  return <CheckAllProvider key={hostname} tab="client-side"><ClientSideDashboard domain={hostname} /></CheckAllProvider>
}
