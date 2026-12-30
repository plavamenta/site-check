import { useCheckAll } from '../../hooks/useCheckAll'
import { needsRetry, retryStep } from '../../utils/retry'
import RetryList from './RetryList'

// Workspace coverage rows, retried through the actions panels register.
export default function RetryNotice({ tab, rows }) {
  const batch = useCheckAll()
  const failed = rows.filter(row => needsRetry(row.status))
  const retry = ids => {
    const plan = new Map()
    for (const row of failed.filter(row => ids.includes(row.id))) {
      const step = retryStep(tab, row.id)
      if (step && !plan.has(step)) plan.set(step, row.label)
    }
    batch.retry([...plan])
  }
  return <RetryList disabled={!batch || batch.running} onRetry={retry}
    items={failed.map(row => ({ ...row, retryable: Boolean(retryStep(tab, row.id)) }))} />
}
