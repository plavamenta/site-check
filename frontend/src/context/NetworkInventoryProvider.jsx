import { useMemo, useState } from 'react'
import { NetworkInventoryContext } from '../hooks/useNetworkInventory'

export default function NetworkInventoryProvider({ children }) {
  const [verification, setVerification] = useState({})
  const [bgpReports, setBGPReports] = useState({})
  const [hostingReports, setHostingReports] = useState({})

  const [discovery, setDiscovery] = useState(null)
  const [manualHostnames, setManualHostnames] = useState([])
  const [cnameReports, setCnameReports] = useState({})

  const value = useMemo(() => ({
    verification,
    setVerification,
    bgpReports,
    setBGPReports,
    hostingReports,
    setHostingReports,
    discovery,
    setDiscovery,
    manualHostnames,
    setManualHostnames,
    cnameReports,
    setCnameReports
  }), [verification, bgpReports, hostingReports, discovery, manualHostnames, cnameReports])

  return (
    <NetworkInventoryContext.Provider value={value}>
      {children}
    </NetworkInventoryContext.Provider>
  )
}
