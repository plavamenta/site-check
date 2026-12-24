import { inScope, normalizeHostname } from './hostInventory.js'

export const DNS_BATCH_SIZE = 15
const COMPLETE_STATUSES = new Set(['Resolved', 'NXDOMAIN', 'No A/AAAA'])
const RESULT_STATUSES = new Set([...COMPLETE_STATUSES, 'Timeout', 'Unknown'])

function hasDNSFields(result) {
  return RESULT_STATUSES.has(result?.status) &&
    Array.isArray(result.ipv4) && Array.isArray(result.ipv6) &&
    Array.isArray(result.public_addresses)
}

export function needsDNSVerification(row) {
  // Keep definitive negative answers as well as resolved names.
  // Partial results, legacy missing classifications and errors can be retried.
  const result = row?.dns
  return !hasDNSFields(result) ||
    !COMPLETE_STATUSES.has(result.status) ||
    Object.keys(result.errors || {}).length > 0 ||
    normalizeHostname(result.domain) !== normalizeHostname(row.hostname)
}

export function selectPendingDNSHostnames(rows, domain) {
  const scope = normalizeHostname(domain)
  return [...new Set(rows.filter(needsDNSVerification)
    .map(row => normalizeHostname(row.hostname))
    .filter(name => name !== scope && inScope(name, scope)))]
}

export function collectDNSUpdates(hostnames, data) {
  if (!Array.isArray(data?.results)) {
    throw new Error('Unexpected DNS verification result.')
  }
  const requested = new Set(hostnames.map(normalizeHostname))
  const updates = {}

  for (const item of data.results) {
    const name = normalizeHostname(item?.domain)
    if (requested.has(name) && hasDNSFields(item)) {
      updates[name] = { ...item, domain: name }
    }
  }
  return updates
}

// Process a fixed inventory snapshot, independent of filtering or pagination.
// Only one batch is in flight. A user cancellation finishes the current batch
// before stopping, so its valid results remain available.
export async function runDNSVerification({
  hostnames, verifyBatch, signal, shouldStop = () => false,
  onProgress = () => {}
}) {
  const names = [...new Set(hostnames)]
  const total = names.length
  let processed = 0
  const result = (status, error = null) => ({ status, processed, total, error })

  for (let offset = 0; offset < total; offset += DNS_BATCH_SIZE) {
    if (signal?.aborted || shouldStop()) return result('cancelled')
    const batch = names.slice(offset, offset + DNS_BATCH_SIZE)

    try {
      const received = await verifyBatch(batch, signal)
      if (signal?.aborted) return result('cancelled')
      if (!Number.isInteger(received) || received < 0 || received > batch.length) {
        return result('failed', 'Unexpected DNS verification progress.')
      }

      processed += received
      onProgress({ processed, total })

      // Preserve valid partial results, but do not silently skip missing
      // responses or immediately retry a failing backend.
      if (received !== batch.length) {
        return result('failed', 'Some DNS verification results were missing.')
      }
    } catch (err) {
      if (signal?.aborted) return result('cancelled')
      return result('failed', err?.message || 'DNS verification failed.')
    }
  }

  return result('completed')
}
