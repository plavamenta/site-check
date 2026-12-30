import { STATUS_LABELS, countsLabel, countResults } from './analysisStatus.js'
import { ALL_REPORT_ITEMS } from './reportDefinitions.js'

const MAX_ENTRIES = 30
const SAME_RUN_MS = 1500

// A live check finished when it leaves "checking". Evidence hydrated from a
// report never passes through that state, so it is not logged twice.
export function recordRun(log, tab, id, previous, next, at = Date.now()) {
  if (previous?.status !== 'checking' || !next || ['checking', 'not_checked'].includes(next.status)) return log
  return [{ tab, id, at, status: next.status }, ...log.filter(row => row.tab !== tab || row.id !== id)].slice(0, MAX_ENTRIES)
}

// What was run most recently, when, and how it ended. One operation that fills
// several checks is one entry.
export function recentActivity({ log = [], report = null, domain, labels = {}, limit = 3 }) {
  const runs = []
  for (const row of [...log].sort((a, b) => b.at - a.at)) {
    const run = runs.find(item => item.tab === row.tab && Math.abs(item.at - row.at) <= SAME_RUN_MS)
    if (run) run.rows.push(row)
    else runs.push({ tab: row.tab, at: row.at, rows: [row] })
  }
  const entries = runs.map(run => {
    // Name the run after its first check in the workspace order.
    const position = row => ALL_REPORT_ITEMS.findIndex(item => item.key === row.tab + ':' + row.id)
    const names = [...run.rows].sort((a, b) => position(a) - position(b)).map(row => ALL_REPORT_ITEMS[position(row)]?.label || row.id)
    return { key: run.tab + run.at, tab: run.tab, at: run.at,
      title: names[0] + (names.length > 1 ? ' and ' + (names.length - 1) + ' more' : ''),
      source: labels[run.tab] || run.tab,
      outcome: run.rows.length === 1 ? STATUS_LABELS[run.rows[0].status] : countsLabel(countResults(run.rows.map(row => ({ status: row.status === 'observed' ? 'ok' : row.status })))) }
  })
  if (report && report.target === domain && report.mode !== 'collected') {
    const at = Date.parse(report.retried_at || report.generated_at)
    if (at) entries.push({ key: 'report' + at, tab: 'report', at,
      title: (report.quick_scan ? 'Quick scan' : 'Report · ' + report.results.length + ' checks') + (report.retried_at ? ' (retried)' : ''),
      source: report.quick_scan ? 'Investigation Summary' : 'Report Builder',
      outcome: (report.cancelled ? 'Cancelled · ' : '') + countsLabel(countResults(report.results)) })
  }
  return entries.sort((a, b) => b.at - a.at).slice(0, limit)
}
