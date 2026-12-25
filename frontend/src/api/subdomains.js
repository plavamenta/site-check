import { apiRequest } from './client.js'
import { inScope } from '../utils/hostInventory.js'

export const DISCOVERY_PAGE_SIZE = 15
export const DISCOVERY_TRANSFER_SIZE = 250

export function readDiscoveryPage(domain, data, snapshotId = null) {
  const ints = ['total_found', 'retained_count', 'total_matching', 'page', 'page_size', 'total_pages', 'dynamic_count']
  if (data?.domain !== domain || !/^[a-f0-9]{32}$/.test(data.snapshot_id || '') ||
      (snapshotId && snapshotId !== data.snapshot_id) ||
      ints.some(key => !Number.isInteger(data[key]) || data[key] < 0) ||
      data.page < 1 || data.page_size < 1 || data.total_pages < data.page ||
      data.retained_count > data.total_found || data.total_matching > data.retained_count ||
      data.dynamic_count > data.retained_count ||
      data.total_pages !== Math.max(1, Math.ceil(data.total_matching / data.page_size)) ||
      !Array.isArray(data.subdomains) ||
      data.subdomains.length !== Math.min(data.page_size,
        Math.max(0, data.total_matching - (data.page - 1) * data.page_size)) ||
      new Set(data.subdomains).size !== data.subdomains.length ||
      !data.details || !data.source_counts ||
      Object.values(data.source_counts).some(count =>
        !Number.isInteger(count) || count < 0 || count > data.retained_count) ||
      data.subdomains.some(name => name === domain || !inScope(name, domain) ||
        !Object.hasOwn(data.details, name) || !Array.isArray(data.details[name]) ||
        data.details[name].some(source => typeof source !== 'string'))) {
    throw new Error('Unexpected Subfinder page or discovery snapshot.')
  }
  return data
}

export async function getDiscoveryPage(domain, {
  page = 1, pageSize = DISCOVERY_PAGE_SIZE, search = '', provider = '',
  hideDynamic = false, interesting = false, snapshotId = null, refresh = false, signal
} = {}) {
  const query = new URLSearchParams({
    page: String(page), page_size: String(pageSize),
    search, provider, hide_dynamic: String(hideDynamic), interesting: String(interesting)
  })
  if (snapshotId) query.set('snapshot_id', snapshotId)
  if (refresh) query.set('refresh', 'true')
  const data = await apiRequest(
    `/api/subdomains/${encodeURIComponent(domain)}?${query}`,
    { signal, errorMessage: 'Subdomain lookup failed' }
  )
  return readDiscoveryPage(domain, data, snapshotId)
}

// Only explicit bulk verification/export transfers every matching page.
// A stable snapshot is required throughout; an expired snapshot aborts the
// operation rather than silently starting another scan or mixing names.
export async function loadDiscoveryInventory(domain, {
  snapshotId, filters = {}, signal, shouldStop = () => false,
  fetchPage = getDiscoveryPage
}) {
  if (!snapshotId) throw new Error('Discover subdomains first.')
  const names = []
  const details = Object.create(null)
  const seen = new Set()
  let expectedTotal = null
  let totalPages = 1
  for (let page = 1; page <= totalPages; page++) {
    if (signal?.aborted || shouldStop()) return null
    const data = await fetchPage(domain, {
      ...filters, page, pageSize: DISCOVERY_TRANSFER_SIZE, snapshotId, signal
    })
    if (signal?.aborted || shouldStop()) return null
    if (data.snapshot_id !== snapshotId || page !== data.page ||
        (expectedTotal !== null && (data.total_matching !== expectedTotal || data.total_pages !== totalPages))) {
      throw new Error('Discovery snapshot changed. Refresh and try again.')
    }
    expectedTotal = data.total_matching
    totalPages = data.total_pages
    for (const name of data.subdomains) {
      if (seen.has(name)) throw new Error('Unexpected duplicate discovery hostname.')
      seen.add(name)
      names.push(name)
      details[name] = data.details[name]
    }
  }
  if (names.length !== expectedTotal) throw new Error('Some discovery pages are missing.')
  return { names, details }
}
