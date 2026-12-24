import APIOutcomeNotice from '../components/shared/APIOutcomeNotice'
import ErrorNotice from '../components/shared/ErrorNotice'
import { useState, useEffect } from 'react'
import { useNetworkInventory } from '../hooks/useNetworkInventory'
import InvestigationScope from '../components/shared/InvestigationScope'

import Subdomains from '../components/discovery/Subdomains'
import ReverseIP from '../components/discovery/ReverseIP'
import DomainPanel from '../components/domain/DomainPanel'
import { getDiscovery } from '../api/discovery'
import CloudStorage from '../components/discovery/CloudStorage'

import '../styles/editorial-domain.css'
import '../styles/editorial-discovery.css'
import '../styles/editorial-final-analysis.css'

function DiscoveryWorkspace({ domain }) {

  const [result, setResult] = useState(null)
  useEffect(() => {
    const controller = new AbortController()

    async function fetchAddresses() {
      try {
        const data = await getDiscovery(domain, { signal: controller.signal })

        if (!controller.signal.aborted) {
          setResult({ domain, data })
        }
      } catch (err) {
        if (err.name !== 'AbortError' && !controller.signal.aborted) {
          setResult({ domain, error: err.message })
        }
      }
    }

    fetchAddresses()

    return () => controller.abort()
  }, [domain])

  const current =
    result?.domain === domain
      ? result
      : null

  const loading = !current
  const addresses = current?.data?.public_addresses || []

  return (
    <div className="infrastructure-discovery">
      <InvestigationScope />
      <APIOutcomeNotice report={current?.data} />
      {current?.error && <ErrorNotice message={current.error} />}

      <p className="panel-description">
        Discover subdomains, associated hosts
        and related network infrastructure.
      </p>

      {/* ==================== SUBDOMAIN DISCOVERY ==================== */}

      <DomainPanel
        key={`subdomain-panel-${domain}`}
        title="Discovered Subdomains"
        defaultExpanded
        accent="#66D9C7"
      >
        <Subdomains
          key={`subdomains-${domain}`}
          domain={domain}
        />
      </DomainPanel>

      {/* ==================== REVERSE IP LOOKUP ==================== */}

      <DomainPanel
        key={`reverse-panel-${domain}`}
        title="Reverse IP Lookup"
        accent="#84B8ED"
      >
        {loading ? (
          <p className="pending">
            Resolving IP addresses...
          </p>
        ) : current?.error ? (
          <p className="data-source">Reverse IP lookup requires a successful public IP discovery.</p>
        ) : (
          <ReverseIP
            key={`reverse-ip-${domain}`}
            addresses={addresses}
          />
        )}
      </DomainPanel>

      <DomainPanel
        key={`cloud-storage-${domain}`}
        title="Cloud Storage Discovery"
        accent="#F2D479"
      >
        <CloudStorage domain={domain} />
      </DomainPanel>

    </div>
  )
}

export default function InfrastructureDiscovery() {
  const { scope } = useNetworkInventory()
  return <DiscoveryWorkspace key={scope} domain={scope} />
}
