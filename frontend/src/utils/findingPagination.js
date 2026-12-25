export const FINDINGS_PAGE_SIZE = 3
export function paginateFindings(findings, requestedPage) {
  const count = findings.length
  const totalPages = Math.max(1, Math.ceil(count / FINDINGS_PAGE_SIZE))
  const page = Math.max(1, Math.min(totalPages, Number.isInteger(requestedPage) ? requestedPage : 1))
  return { page, totalPages, visible: findings.slice((page - 1) * FINDINGS_PAGE_SIZE, page * FINDINGS_PAGE_SIZE),
    start: count ? (page - 1) * FINDINGS_PAGE_SIZE + 1 : 0,
    end: Math.min(page * FINDINGS_PAGE_SIZE, count) }
}
