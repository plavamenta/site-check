import { inScope, normalizeHostname } from './hostInventory.js'

// Do not trust a broader namespace merely because it arrived in an API response.
export function readScopeMetadata(target, response) {
  const hostname = normalizeHostname(target)
  const registered = normalizeHostname(response?.registered_domain)
  if (response?.target_hostname !== hostname ||
      response?.default_scope !== hostname || !inScope(hostname, registered)) {
    throw new Error('Unexpected investigation scope response.')
  }
  const allowedScopes = [...new Set([hostname, registered])]
  if (!Array.isArray(response?.allowed_scopes) ||
      response.allowed_scopes.length !== allowedScopes.length ||
      allowedScopes.some(scope => !response.allowed_scopes.includes(scope))) {
    throw new Error('Unexpected investigation scope options.')
  }
  return { registeredDomain: registered, allowedScopes }
}

export const EMPTY_INVENTORY = Object.freeze({
  verification: Object.freeze({}),
  bgpReports: Object.freeze({}),
  hostingReports: Object.freeze({}),
  discovery: null,
  manualHostnames: Object.freeze([]),
  discoverySources: Object.freeze({}),
  cnameReports: Object.freeze({})
})

export function getScopeInventory(inventories, scope) {
  return Object.hasOwn(inventories, scope) ? inventories[scope] : EMPTY_INVENTORY
}

export function updateScopeInventory(inventories, scope, field, update) {
  const previous = getScopeInventory(inventories, scope)
  const value = typeof update === 'function' ? update(previous[field]) : update
  if (Object.is(previous[field], value)) return inventories
  return { ...inventories, [scope]: { ...previous, [field]: value } }
}

function inventoryObservationTime(field, entry) {
  if (field === 'verification') return Date.parse(entry?.verified_at)
  return Date.parse(entry?.report?.api?.checked_at || entry?.report?.checked_at)
}

export function mergeInventoryTransfer(inventories, transfer, previous) {
  let next = inventories
  const sameScope = previous?.scope === transfer.scope && previous?.domain === transfer.domain
  for (const [field, entries] of Object.entries(transfer.inventory || {})) {
    next = updateScopeInventory(next, transfer.scope, field, before => {
      let merged = before
      for (const [key, entry] of Object.entries(entries)) {
        // A retry of one section must not re-import saved native references
        // from unrelated sections over newer manual work.
        if (sameScope && previous.inventory?.[field]?.[key] === entry) continue
        const oldTime = inventoryObservationTime(field, before[key])
        const newTime = inventoryObservationTime(field, entry)
        if (Number.isFinite(oldTime) && (!Number.isFinite(newTime) || newTime <= oldTime)) continue
        if (before[key] === entry) continue
        if (merged === before) merged = { ...before }
        merged[key] = entry
      }
      return merged
    })
  }
  return next
}
