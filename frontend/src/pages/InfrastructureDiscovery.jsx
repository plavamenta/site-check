import { useState, useEffect } from 'react'
import { useParams } from 'react-router'

import Subdomains from '../components/discovery/Subdomains'
import ReverseIP from '../components/discovery/ReverseIP'
import DomainPanel from '../components/domain/DomainPanel'
import { apiRequest } from '../api/client'

import '../styles/editorial-domain.css'
import '../styles/editorial-discovery.css'

function InfrastructureDiscovery() {

  const { domain } = useParams()

  const [result, setResult] = useState(null)

  useEffect(() => {
  const controller = new AbortController()

  async function fetchAddresses() {
    try {
      const data = await apiRequest(
        `/api/discovery/${encodeURIComponent(domain)}`,
        {
          signal: controller.signal,
          errorMessage: 'IP discovery failed'
        }
      )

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

  const addresses =
    current?.data?.public_addresses || []

  return (

    <div className="infrastructure-discovery">

      

      <p className="panel-description">
        Discover subdomains, associated hosts
        and related network infrastructure.
      </p>

      {/* ==================== SUBDOMAIN DISCOVERY ==================== */}

      <DomainPanel
        key={`subdomain-panel-${domain}`}
        title="Discovered Subdomains"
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

          <p className="error">
            {current.error}
          </p>

        ) : (

          <ReverseIP
            key={`reverse-ip-${domain}`}
            addresses={addresses}
          />

        )}

      </DomainPanel>

    </div>

  )

}

export default InfrastructureDiscovery
