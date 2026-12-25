import AnalysisState from './AnalysisState'
import ErrorNotice from './ErrorNotice'

const LABELS = {
  partial: 'Partial result',
  no_data: 'No data returned',
  unavailable: 'Lookup unavailable',
  blocked: 'Lookup blocked',
  rate_limited: 'Rate limited',
  error: 'Lookup failed'
}

export default function APIOutcomeNotice({ report }) {
  const api = report?.api
  if (!api || api.status === 'ok') return null
  const warnings = api.warnings.filter(
    warning => warning !== api.error?.message
  )
  return (
    <div className="data-source" role="status">
      {api.status === 'no_data' ? <AnalysisState>{LABELS[api.status]}</AnalysisState> : <strong>{LABELS[api.status]}</strong>}
      {api.error && <ErrorNotice message={api.error.message} />}
      {warnings.length > 0 && (
        <ul>
          {warnings.map(warning => (
            <li key={warning}>{warning}</li>
          ))}
       </ul>
      )}
    </div>
  )
}
