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
  return (
    <div className="data-source" role="status">
      <strong>{LABELS[api.status]}</strong>
      {api.error && <ErrorNotice message={api.error.message} />}
      {api.warnings.length > 0 && (
        <ul>{api.warnings.map(warning => <li key={warning}>{warning}</li>)}</ul>
      )}
    </div>
  )
}
