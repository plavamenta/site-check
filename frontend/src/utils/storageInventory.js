import {
  buildCollectedHostInventory,
  buildHostInventory,
  normalizeHostname
} from './hostInventory.js'

export function buildStorageInventory(
  domain,
  discovery,
  manual,
  verification,
  cnameReports
) {
  const scope = normalizeHostname(domain)

  const names = discovery?.domain === scope
    ? discovery.data?.subdomains
    : []

  const paginated = discovery?.domain === scope && Number.isInteger(discovery.data?.retained_count)
  const hosts = paginated
    ? buildCollectedHostInventory(scope, manual, verification, cnameReports)
    : buildHostInventory(scope, names, manual, verification, cnameReports)

  const references = []
  let checked = 0
  let incomplete = 0

  for (const host of hosts) {
    if (!Array.isArray(host.dns?.storage_references)) {
      continue
    }

    checked++

    if (
      ['Timeout', 'Unknown', 'Unverified'].includes(host.dns.status) ||
      Object.keys(host.dns.errors || {}).length
    ) {
      incomplete++
    }

    const seen = new Set()

    for (const item of host.dns.storage_references) {
      if (
        item?.access_status !== 'not_verified' ||
        typeof item.endpoint !== 'string' ||
        typeof item.provider !== 'string'
      ) {
        continue
      }

      const key = JSON.stringify([
        item.provider,
        item.endpoint,
        item.hostname,
        item.bucket
      ])

      if (seen.has(key)) continue

      seen.add(key)

      references.push({
        ...item,
        discovered_hostname: host.hostname,
        dns_status: host.dns.status
      })
    }
  }

  return {
    total: hosts.length,
    discovered: paginated ? discovery.data.retained_count : hosts.length,
    checked,
    incomplete,
    references
  }
}