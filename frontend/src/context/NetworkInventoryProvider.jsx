import { useEffect, useMemo, useState } from 'react'
import { apiRequest } from '../api/client'
import { NetworkInventoryContext } from '../hooks/useNetworkInventory'
import { normalizeHostname } from '../utils/hostInventory'
import {
  getScopeInventory, readScopeMetadata, updateScopeInventory
} from '../utils/investigationScope'

export default function NetworkInventoryProvider({ domain, children }) {
  const targetHostname = normalizeHostname(domain)
  const [selectedScope, setSelectedScope] = useState(targetHostname)
  const [metadata, setMetadata] = useState(null)
  const [inventories, setInventories] = useState({})

  useEffect(() => {
    const controller = new AbortController()
    apiRequest(`/api/investigation-scope/${encodeURIComponent(targetHostname)}`, {
      signal: controller.signal,
      errorMessage: 'Investigation scope lookup failed'
    })
      .then(data => {
        if (!controller.signal.aborted) setMetadata(readScopeMetadata(targetHostname, data))
      })
      .catch(error => {
        if (!controller.signal.aborted) setMetadata({ error: error.message })
      })
    return () => controller.abort()
  }, [targetHostname])

  const allowedScopes = metadata?.allowedScopes || [targetHostname]
  const scope = allowedScopes.includes(selectedScope) ? selectedScope : targetHostname
  const inventory = getScopeInventory(inventories, scope)

  // Each callback captures its own scope, so even a late completion cannot
  // overwrite the inventory of a different investigation scope.
  const setters = useMemo(() => {
    const setter = field => update => setInventories(previous =>
      updateScopeInventory(previous, scope, field, update))
    return {
      setVerification: setter('verification'),
      setBGPReports: setter('bgpReports'),
      setHostingReports: setter('hostingReports'),
      setDiscovery: setter('discovery'),
      setManualHostnames: setter('manualHostnames'),
      setCnameReports: setter('cnameReports')
    }
  }, [scope])

  const value = {
    ...inventory, ...setters,
    targetHostname,
    registeredDomain: metadata?.registeredDomain || null,
    scope,
    allowedScopes,
    scopeLoading: metadata === null,
    scopeError: metadata?.error,
    changeScope(next) {
      if (allowedScopes.includes(next)) setSelectedScope(next)
    }
  }

  return (
    <NetworkInventoryContext.Provider value={value}>
      {children}
    </NetworkInventoryContext.Provider>
  )
}
