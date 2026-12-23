import { useMemo, useState } from 'react'
import { NetworkInventoryContext } from '../hooks/useNetworkInventory'

export default function NetworkInventoryProvider({ children }) {
  const [verification, setVerification] = useState({})
  const [bgpReports, setBGPReports] = useState({})

  const value = useMemo(() => ({
    verification,
    setVerification,
    bgpReports,
    setBGPReports
  }), [verification, bgpReports])

  return (
    <NetworkInventoryContext.Provider value={value}>
      {children}
    </NetworkInventoryContext.Provider>
  )
}
