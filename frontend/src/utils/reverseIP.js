import { isHostname } from './analysisTarget.js'

export const REVERSE_IP_PAGE_SIZE = 15
export const MAX_PROVIDER_PAGES = 25

function dateValue(value) {
  return value === null ? -Infinity : Date.parse(value)
}

export function mergeReversePage(previous, report, requestedCursor, ip) {
  if (report.ip !== ip || !Array.isArray(report.resolutions) ||
      !report.resolutions.every(row => isHostname(row?.domain) &&
        (row.last_seen === null || Number.isFinite(Date.parse(row.last_seen)))) ||
      !(report.next_cursor === null || typeof report.next_cursor === 'string')) {
    throw new Error('Unexpected Reverse IP response.')
  }
  const rows = new Map((previous?.rows || []).map(row => [row.domain, row]))
  for (const row of report.resolutions) {
    const existing = rows.get(row.domain)
    if (!existing || dateValue(row.last_seen) > dateValue(existing.last_seen)) {
      rows.set(row.domain, { ...row, pageCursor: requestedCursor })
    }
  }
  const cursors = [...(previous?.cursors || []), requestedCursor]
  const repeated = report.next_cursor !== null && cursors.includes(report.next_cursor)
  return {
    rows: [...rows.values()].sort((a, b) =>
      dateValue(b.last_seen) - dateValue(a.last_seen) ||
      a.domain.localeCompare(b.domain)),
    cursors,
    nextCursor: repeated ? null : report.next_cursor,
    paginationIncomplete: repeated || (report.potentially_truncated && !report.next_cursor),
    totalRecords: report.total_records ?? previous?.totalRecords ?? null,
    skipped: (previous?.skipped || 0) + (report.skipped_records || 0),
    api: report.api,
  }
}

// Each DNS verification request must reference the cached provider page
// containing those hostnames, even when a displayed page spans several pages.
export function groupReverseVerification(rows) {
  const groups = new Map()
  for (const row of rows.slice(0, REVERSE_IP_PAGE_SIZE)) {
    if (!groups.has(row.pageCursor)) groups.set(row.pageCursor, [])
    groups.get(row.pageCursor).push(row.domain)
  }
  return [...groups].map(([cursor, hostnames]) => ({ cursor, hostnames }))
}
