import { ALL_REPORT_ITEMS } from './reportDefinitions.js'
import { needsRetry } from './retry.js'

const itemFor = key => ALL_REPORT_ITEMS.find(item => item.key === key)
const RANK = { ok: 3, no_data: 3, partial: 2 }
const NOT_IMPROVED = 'Retry did not return a better result; the earlier one is kept.'

// Saved manual IOC evidence has nothing to rerun.
export function retryableRows(report) {
  if (!report || report.mode === 'collected') return []
  return report.results.filter(row => needsRetry(row.status) && itemFor(row.key) && itemFor(row.key).operation !== 'manual')
}

// Mapping is derived from DNS verification, so both run together.
export function retryPlan(report, keys) {
  const wanted = new Set(keys)
  if (wanted.has('network:mapping') && report.results.some(row => row.key === 'discovery:verification')) wanted.add('discovery:verification')
  return ALL_REPORT_ITEMS.filter(item => wanted.has(item.key))
}

// Only the requested rows may change, and never for a worse outcome.
export function mergeRetry(previous, next, keys) {
  const fresh = new Map(next.results.filter(row => keys.includes(row.key)).map(row => [row.key, row]))
  const results = previous.results.map(row => {
    const retried = fresh.get(row.key)
    if (!retried) return row
    if ((RANK[retried.status] ?? 1) >= (RANK[row.status] ?? 1)) return retried
    return { ...row, warnings: [...new Set([...(row.warnings || []), NOT_IMPROVED])] }
  })
  return { ...previous, results, retried_at: next.generated_at, cancelled: next.cancelled }
}

// Panels keep what the first run delivered; the retry adds what it observed.
export function mergeTransfer(previous, next, report) {
  if (!next) return previous ? { ...previous, report } : previous
  if (!previous || previous.domain !== next.domain || previous.scope !== next.scope) return { ...next, report }
  return { ...next, report,
    responses: Object.assign(Object.create(null), previous.responses, next.responses),
    discovery: next.discovery || previous.discovery,
    inventory: Object.fromEntries(Object.keys(next.inventory).map(key => [key, { ...previous.inventory[key], ...next.inventory[key] }])) }
}
