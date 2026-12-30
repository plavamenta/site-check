import { Link } from 'react-router'
import ReportPreview from '../components/report/ReportPreview'
import report from '../data/sampleReport.json'
import { useDocumentTitle } from '../hooks/useDocumentTitle'
import { formatDateTime } from '../utils/formatters'

// Works without the backend or API keys: the data ships with the frontend.
export default function SampleReport() {
  useDocumentTitle('Sample report')
  const { recorded_at: recordedAt, not_included: notIncluded } = report.sample
  return (
    <div className="dashboard editorial-dashboard sample-page">
      <header className="editorial-topbar">
        <Link to="/" className="editorial-brand">Site/Check<span>.</span></Link>
        <span className="editorial-eyebrow">SAMPLE REPORT</span>
      </header>
      <main className="dashboard-content editorial-content">
        <div className="sample-banner" role="note">
          <strong>Sample data — {report.target}</strong>
          <p>Recorded on {formatDateTime(recordedAt, { utc: true, compact: true })}. Nothing on this page is checked live, and the site may have changed since.</p>
          {notIncluded.length > 0 && <p className="data-source">Not in this sample: {notIncluded.join(', ')}. Reputation providers are never included.</p>}
          <p><Link to="/">Check a domain yourself →</Link></p>
        </div>
        <ReportPreview report={report} title="Sample report" defaultExpanded />
      </main>
    </div>
  )
}
