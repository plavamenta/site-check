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
