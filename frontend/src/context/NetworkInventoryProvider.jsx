import { useEffect, useMemo, useState } from 'react'
import { useReportRun } from '../hooks/useReportRun'
import { apiRequest } from '../api/client'
import { NetworkInventoryContext } from '../hooks/useNetworkInventory'
import { normalizeHostname } from '../utils/hostInventory'
import {
  getScopeInventory, readScopeMetadata, updateScopeInventory
} from '../utils/investigationScope'
import { readInventorySession, saveInventorySession } from '../utils/inventorySession'

export default function NetworkInventoryProvider({ domain, children }) {
  const targetHostname = normalizeHostname(domain)
  const [initial] = useState(() => readInventorySession(targetHostname))
  const [selectedScope, setSelectedScope] = useState(initial.selectedScope)
  const [metadata, setMetadata] = useState(null)
  const [inventories, setInventories] = useState(initial.inventories)
  const [storageWarning, setStorageWarning] = useState(false)
  const transfer = useReportRun()?.transfer
  const [seenTransfer, setSeenTransfer] = useState(null)
  if (seenTransfer !== transfer) {
    setSeenTransfer(transfer)
    if (transfer?.domain === targetHostname && initial.inventories && transfer.scope) {
      setInventories(previous => {
        let next = previous
        for (const [field, entries] of Object.entries(transfer.inventory)) {
          if (Object.keys(entries).length) next = updateScopeInventory(next, transfer.scope, field, old => ({ ...old, ...entries }))
        }
        return next
      })
    }
  }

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

  // Debounce bulk evidence updates, but flush the last completed state before
  // a full page reload. Don't persist passive discovery pages.
  useEffect(() => {
    const persist = () => saveInventorySession(
      targetHostname, metadata?.allowedScopes ? scope : selectedScope, inventories
    )
    const timer = setTimeout(() => setStorageWarning(!persist()), 250)
    const flush = () => { persist() }
    window.addEventListener('pagehide', flush)
    return () => {
      clearTimeout(timer)
      window.removeEventListener('pagehide', flush)
    }
  }, [targetHostname, selectedScope, scope, metadata, inventories])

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
      setDiscoverySources: setter('discoverySources'),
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
    inventoryRestoredAt: Object.hasOwn(initial.inventories, scope) ? initial.savedAt : null,
    inventoryStorageWarning: storageWarning,
    changeScope(next) {
      if (allowedScopes.includes(next)) setSelectedScope(next)
    }
  }

  return (
    <NetworkInventoryContext.Provider value={value}>
      {metadata === null && selectedScope !== targetHostname
        ? <p className="pending" role="status">Restoring investigation scope…</p>
        : children}
    </NetworkInventoryContext.Provider>
  )
}
