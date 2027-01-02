import { ALL_REPORT_ITEMS, projectResult, reportContext } from './reportDefinitions.js'
import { inheritObservationOrder, requestKey } from './analysisRequestIdentity.js'
import { needsDNSVerification } from './dnsVerification.js'
import { needsRetry } from './retry.js'

const itemFor = key => ALL_REPORT_ITEMS.find(item => item.key === key)
const RANK = { ok: 3, no_data: 3, partial: 2 }
const rank = status => RANK[status] ?? 1
const newerOrUnknown = (before, after) => {
  const a = Date.parse(before), b = Date.parse(after)
  return !Number.isFinite(a) || !Number.isFinite(b) || b >= a
}
const improves = (before, after) => after && after.status !== 'cancelled' &&
  (!before || (rank(after.status) >= rank(before.status) && newerOrUnknown(before.checked_at, after.checked_at)))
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
  const rerun = new Set(retryPlan(previous, keys).map(item => item.key))
  const fresh = new Map(next.results.filter(row => rerun.has(row.key)).map(row => [row.key, row]))
  const results = previous.results.map(row => {
    const retried = fresh.get(row.key)
    if (!retried) return row
    if (improves(row, retried)) return retried
    return inheritObservationOrder(row, { ...row, warnings: [...new Set([...(row.warnings || []), NOT_IMPROVED])] })
  })
  const ipChoice = { ...previous.ip_choice }
  for (const row of results) {
    const original = previous.results.find(item => item.key === row.key)
    const item = itemFor(row.key)
    if (item?.ipPrefix && row !== original && fresh.get(row.key) === row) {
      const kind = item.targetIP ? 'target' : 'scope'
      if (next.ip_choice?.[kind]) ipChoice[kind] = next.ip_choice[kind]
    }
  }
  return { ...previous, results, ip_choice: ipChoice, retried_at: next.generated_at, cancelled: next.cancelled }
}

// Retry projections and native observations obey the same no-regression rule.
// A shared response is indivisible; retain the earlier native response if
// importing the newer one would degrade any section of that response.
function chooseRaw(before, after, items = []) {
  if (!before) return after
  if (!after || !improves(before.api, after.api)) return before
  try {
    for (const item of items) {
      const old = projectResult(item, before), fresh = projectResult(item, after)
      if (!improves(old, fresh)) return before
    }
  } catch { return before }
  return after
}

function mergeEntries(before = {}, after = {}, choose) {
  const result = { ...before }
  for (const [key, value] of Object.entries(after)) result[key] = choose(before[key], value)
  return result
}

export function mergeTransfer(previous, next, report) {
  if (!next) return previous ? { ...previous, report } : previous
  if (!previous || previous.domain !== next.domain || previous.scope !== next.scope || previous.targetURL !== next.targetURL) return { ...next, report }
  const context = reportContext(next.domain, next.scope, next.targetURL)
  const itemsByURL = new Map()
  for (const item of ALL_REPORT_ITEMS.filter(item => item.url && !item.operation)) {
    const key = requestKey(item.url(context))
    itemsByURL.set(key, [...(itemsByURL.get(key) || []), item])
  }
  const responses = Object.assign(Object.create(null), previous.responses)
  for (const [key, raw] of Object.entries(next.responses)) {
    responses[key] = chooseRaw(previous.responses[key], raw, itemsByURL.get(key))
  }
  const discovery = chooseRaw(previous.discovery, next.discovery)
  const inventory = {}
  for (const field of new Set([...Object.keys(previous.inventory), ...Object.keys(next.inventory)])) {
    if (field === 'discoverySources') {
      inventory[field] = discovery === next.discovery ? next.inventory[field] || {} : previous.inventory[field] || {}
      continue
    }
    inventory[field] = mergeEntries(previous.inventory[field], next.inventory[field], (before, after) => {
      if (!before) return after
      if (field === 'verification') {
        const oldComplete = !needsDNSVerification({ hostname: before.domain, dns: before })
        const newComplete = !needsDNSVerification({ hostname: after.domain, dns: after })
        return (oldComplete && !newComplete) || !newerOrUnknown(before.verified_at, after.verified_at) ? before : after
      }
      return chooseRaw(before.report, after.report) === after.report ? after : before
    })
  }
  return { ...next, report, responses, discovery, inventory }
}
