import { CNAME_STATUSES, inScope, normalizeHostname } from './hostInventory.js'
import { normalizeIP } from './infrastructureMapping.js'
import { EMPTY_INVENTORY } from './investigationScope.js'

// One active investigation per browser tab. The passive discovery snapshot
// remains in the backend cache; only locally collected evidence is saved.
export const INVENTORY_SESSION_KEY = 'sitecheck:network-inventory:v1'
const VERSION = 1
const DNS_STATUSES = new Set(['Resolved', 'NXDOMAIN', 'No A/AAAA', 'Timeout', 'Unknown'])

const isRecord = value => value !== null && typeof value === 'object' && !Array.isArray(value)
const isStrings = value => Array.isArray(value) && value.every(item => typeof item === 'string')
const entries = value => isRecord(value) ? Object.entries(value) : []
const isScope = (target, scope) => scope === normalizeHostname(scope) && inScope(target, scope)
const isHost = (name, scope) => name === normalizeHostname(name) && name !== scope && inScope(name, scope)
const mapEntries = (value, predicate) => Object.fromEntries(entries(value).filter(
  ([key, item]) => predicate(key, item)
))

function matchingIPReport(ip, entry) {
  return Boolean(normalizeIP(ip) && isRecord(entry) &&
    (entry.report ? isRecord(entry.report) && normalizeIP(entry.report.ip) === normalizeIP(ip)
      : typeof entry.error === 'string'))
}

function restoreInventory(scope, inventory) {
  const verification = mapEntries(inventory.verification, (name, item) =>
    isHost(name, scope) && isRecord(item) && item.domain === name &&
    DNS_STATUSES.has(item.status) && isStrings(item.ipv4) &&
    isStrings(item.ipv6) && isStrings(item.public_addresses))
  const cnameReports = mapEntries(inventory.cnameReports, (name, entry) => {
    if (!isHost(name, scope) || !isRecord(entry)) return false
    if (!entry.report) return typeof entry.error === 'string'
    const report = entry.report
    return report.hostname === name && report.domain === scope &&
      Object.hasOwn(CNAME_STATUSES, report.status) &&
      Array.isArray(report.cname_chain) && Array.isArray(report.resolvers) &&
      report.resolvers.every(item => Array.isArray(item?.chain))
  })
  const bgpReports = mapEntries(inventory.bgpReports, (ip, entry) =>
    matchingIPReport(ip, entry) && (!entry.report ||
      (['observed', 'not_observed', 'unavailable'].includes(entry.report.status) &&
        Array.isArray(entry.report.origin_asns))))
  const hostingReports = mapEntries(inventory.hostingReports, matchingIPReport)
  return {
    ...EMPTY_INVENTORY,
    verification, cnameReports, bgpReports, hostingReports,
    discoverySources: mapEntries(inventory.discoverySources, (name, sources) =>
      isHost(name, scope) && isStrings(sources)),
    manualHostnames: [...new Set(Array.isArray(inventory.manualHostnames)
      ? inventory.manualHostnames.filter(name => isHost(name, scope)) : [])]
  }
}

function emptySession(target) {
  return { selectedScope: target, inventories: {}, savedAt: null }
}

export function readInventorySession(target, storage) {
  const empty = emptySession(target)
  try {
    const raw = (storage ?? globalThis.sessionStorage)?.getItem(INVENTORY_SESSION_KEY)
    if (!raw) return empty
    const record = JSON.parse(raw)
    if (record?.version !== VERSION || record.target !== target ||
        !isRecord(record.inventories) || !Number.isFinite(record.savedAt)) return empty
    return {
      selectedScope: isScope(target, record.selectedScope) ? record.selectedScope : target,
      // Parent scope evidence is not used until the backend authorizes that scope.
      inventories: Object.fromEntries(entries(record.inventories)
        .filter(([scope, inventory]) => isScope(target, scope) && isRecord(inventory))
        .map(([scope, inventory]) => [scope, restoreInventory(scope, inventory)])),
      savedAt: record.savedAt
    }
  } catch {
    // Disabled storage or corrupt data must not prevent an investigation.
    return empty
  }
}

export function saveInventorySession(target, selectedScope, inventories, storage) {
  try {
    const destination = storage ?? globalThis.sessionStorage
    if (!destination) return false
    const evidence = Object.fromEntries(entries(inventories)
      .filter(([scope, inventory]) => isScope(target, scope) && isRecord(inventory))
      .map(([scope, inventory]) => {
        // Explicit allowlist: never store full Subfinder pages, request state,
        // target URLs, credentials or unrelated analysis modules.
        const { verification, cnameReports, bgpReports, hostingReports,
          discoverySources, manualHostnames } = inventory
        return [scope, { verification, cnameReports, bgpReports, hostingReports,
          discoverySources, manualHostnames }]
      }).filter(([, inventory]) => Object.values(inventory).some(value =>
        (Array.isArray(value) || isRecord(value)) && Object.keys(value).length > 0
      )))
    destination.setItem(INVENTORY_SESSION_KEY, JSON.stringify({
      version: VERSION, target, selectedScope, inventories: evidence, savedAt: Date.now()
    }))
    return true
  } catch {
    // A quota error leaves the last successful snapshot intact. Live results
    // remain usable and exportable even when they cannot be persisted.
    return false
  }
}

export function clearInventorySession(storage) {
  try {
    (storage ?? globalThis.sessionStorage)?.removeItem(INVENTORY_SESSION_KEY)
  } catch {
    // If browser storage is unavailable, normal analysis still works.
  }
}
