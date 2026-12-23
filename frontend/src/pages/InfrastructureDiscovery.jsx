import ErrorNotice from '../components/shared/ErrorNotice'
import { useState, useEffect, useRef } from 'react'
import { useParams } from 'react-router'

import Subdomains from '../components/discovery/Subdomains'
import ReverseIP from '../components/discovery/ReverseIP'
import DomainPanel from '../components/domain/DomainPanel'
import { getDiscovery } from '../api/discovery'
import CloudStorage from '../components/discovery/CloudStorage'
import DanglingDNS from '../components/discovery/DanglingDNS'
import { useDanglingDNS } from '../hooks/useDanglingDNS'

import '../styles/editorial-domain.css'
import '../styles/editorial-discovery.css'

function InfrastructureDiscovery() {
  const { domain } = useParams()

  const [result, setResult] = useState(null)
  const audit = useDanglingDNS(domain)
  const cnamePanelRef = useRef(null)
  const [cnamePanelRequest, setCnamePanelRequest] = useState(null)

  const cnamePanelVersion = cnamePanelRequest?.domain === domain
    ? cnamePanelRequest.version
    : 0

  function inspectCNAME(hostname) {
    if (audit.loading) return

    setCnamePanelRequest(previous => ({
      domain,
      version: previous?.domain === domain ? previous.version + 1 : 1
    }))
    audit.checkHostname(hostname)

    requestAnimationFrame(() => {
      cnamePanelRef.current?.scrollIntoView({
        behavior: 'smooth',
        block: 'start'
      })
    })
  }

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
          onInspectCNAME={inspectCNAME}
          inspectDisabled={audit.loading}
        />
      </DomainPanel>

      {/* ==================== SUBDOMAIN TAKEOVER INDICATORS ==================== */}

      <div ref={cnamePanelRef}>
        <DomainPanel
          key={`dangling-dns-panel-${domain}-${cnamePanelVersion}`}
          title="Subdomain Takeover Indicators"
          accent="#F38C9B"
          defaultExpanded={cnamePanelVersion > 0}
        >
          <DanglingDNS audit={audit} />
        </DomainPanel>
      </div>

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
          <ErrorNotice message={current.error} />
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

export default InfrastructureDiscovery
