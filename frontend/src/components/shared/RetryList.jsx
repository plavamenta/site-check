import StatusMark from './StatusMark'

// The single "what failed, why, try again" list used by workspaces and reports.
export default function RetryList({ items, disabled, onRetry, allLabel = 'Retry all' }) {
  if (!items.length) return null
  const retryable = items.filter(item => item.retryable !== false)
  return <div className="retry-notice">
    <div className="workspace-heading-row"><h4>Needs attention · {items.length}</h4>
      {retryable.length > 1 && <button type="button" disabled={disabled} onClick={() => onRetry(retryable.map(item => item.id))}>{allLabel}</button>}
    </div>
    <ul>{items.map(item => <li key={item.id}>
      <span><strong>{item.label}</strong> <StatusMark status={item.status}/><small>{item.reason}</small></span>
      {item.retryable !== false && <button type="button" disabled={disabled} aria-label={'Try again: ' + item.label} onClick={() => onRetry([item.id])}>Try again</button>}
    </li>)}</ul>
  </div>
}
