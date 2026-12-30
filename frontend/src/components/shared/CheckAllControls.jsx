import { useCheckAll } from '../../hooks/useCheckAll'

export function CheckAllButton({ disabled = false }) {
  const batch = useCheckAll()
  return <button type="button" className="overview-check-all" disabled={disabled || !batch?.hasPlan || batch.running}
    title={!batch?.hasPlan ? 'Not implemented' : disabled ? 'Select a valid target first' : 'Run all checks for the current section'}
    onClick={() => batch?.start()}>
    {batch?.running && !batch.retrying ? 'Checking…' : 'Check all'}
  </button>
}

export function CheckAllStatus() {
  const batch = useCheckAll()
  if (!batch) return null
  if (batch.progress) {
    const { label, completed, total } = batch.progress
    return <p className="overview-batch-status" role="status">Running {completed + 1}/{total} · {label}…</p>
  }
  if (!batch.outcomes) return null
  const skipped = batch.outcomes.filter(item => ['skipped', 'failed'].includes(item.status))
  return <div className="overview-batch-status" role="status">
    <span>{batch.retrying ? 'Retry' : 'Check all'} finished · {batch.outcomes.filter(item => item.status === 'attempted').length} actions run · {batch.outcomes.filter(item => item.status === 'reused').length} existing checks reused{skipped.length ? ' · ' + skipped.length + ' not completed' : ''}. Review individual check results above.</span>
    {skipped.length > 0 && <ul>{skipped.map(item => <li key={item.id}>{item.label}: {item.reason}</li>)}</ul>}
  </div>
}
