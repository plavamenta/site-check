import AnalysisState from '../shared/AnalysisState'
import APIOutcomeNotice from '../shared/APIOutcomeNotice'
import ErrorNotice from '../shared/ErrorNotice'
import { formatDateTime } from '../../utils/formatters'

export default function HistoryControls({ state, label }) {
  const { report, error, pending, lookup } = state
  return <>
    <div className="history-actions">
      <button type="button" disabled={pending} onClick={() => lookup(Boolean(report))}>
        {pending ? 'Retrieving history…' : report ? 'Refresh history' : label}
      </button>
    </div>
    {pending && <AnalysisState kind="loading">Retrieving history…</AnalysisState>}
    {error && <ErrorNotice message={error} />}
    <APIOutcomeNotice report={report} />
    {report?.api && <p className="data-source">
      Source: {report.api.source} · Checked: {formatDateTime(report.api.checked_at, { utc: true, compact: true })}
      {' · '}{report.api.cached === true ? 'Cached result' : report.api.cached === false ? 'Live result' : 'Cache status unavailable'}
    </p>}
  </>
}

export function HistoryPagination({ page, total, setPage }) {
  if (total <= 1) return null
  return <div className="pagination">
    <button type="button" disabled={page === 1} onClick={() => setPage(page - 1)}>Previous</button>
    <span className="pagination-counter">Page {page} of {total}</span>
    <button type="button" disabled={page === total} onClick={() => setPage(page + 1)}>Next</button>
  </div>
}
