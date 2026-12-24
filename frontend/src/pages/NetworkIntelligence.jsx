import { useParams } from 'react-router'
import { useMemo } from 'react'
import ErrorNotice from '../components/shared/ErrorNotice'
import DomainPanel from '../components/domain/DomainPanel'
import NetworkInfrastructure from '../components/domain/NetworkInfrastructure'
import IPIntelligence from '../components/domain/IPIntelligence'
import IPPrivacy from '../components/domain/IPPrivacy'
import { useDomainInfo } from '../hooks/useDomainInfo'
import { useNetworkInventory } from '../hooks/useNetworkInventory'
import { buildInfrastructureRows } from '../utils/infrastructureMapping'
import { buildHostInventory, normalizeHostname } from '../utils/hostInventory'
import BGPInfo from '../components/network/BGPInfo'
import InfrastructureMapping from '../components/network/InfrastructureMapping'

import '../styles/editorial-domain.css'
import '../styles/editorial-final-analysis.css'
import { ipDeliveryIndicators } from '../utils/deliveryIndicators'
import { buildNetworkExport } from '../utils/resultExport'

function NetworkIntelligence() {
  const { domain } = useParams()
  const { data, loading, error } = useDomainInfo()
  const { verification, bgpReports, hostingReports, discovery, manualHostnames, cnameReports } = useNetworkInventory()
  const scope = normalizeHostname(domain)
  const inventory = useMemo(
    () => buildHostInventory(scope, discovery?.domain === scope
      ? discovery.data?.subdomains : [], manualHostnames, verification, cnameReports),
    [scope, discovery, manualHostnames, verification, cnameReports]
  )

  const mappingRows = useMemo(
    () => buildInfrastructureRows(domain, data, verification, bgpReports, hostingReports),
    [domain, data, verification, bgpReports, hostingReports]
  )
  const exportData = buildNetworkExport(scope, mappingRows.map(row => ({ ...row, deliveryIndicators: ipDeliveryIndicators(row) })))
  const publicMappingIPs = mappingRows
    .filter(row => row.addressScope === 'Public')
    .map(row => row.ip)

  return (
    <div className="general-info network-intelligence">
      
      {loading && <p>Retrieving network information...</p>}
      {error && <ErrorNotice message={error} />}

      <NetworkInfrastructure
        key={`network-infrastructure-${domain}`}
        data={data}
        loading={loading}
        error={error}
      />

      <IPIntelligence
        key={`ip-intelligence-${domain}`}
        data={data}
        loading={loading}
      />

      <BGPInfo
        key={`bgp-${domain}`}
        addresses={publicMappingIPs}
        mappingRows={mappingRows}
        hostingDetails={data?.hosting?.ip_details || []}
        domainLoading={loading}
      />

      <InfrastructureMapping
        key={`mapping-${domain}`}
        rows={mappingRows}
        exportData={exportData}
        inventory={inventory}
        loading={loading}
      />

      <DomainPanel
        title="Network Privacy & Proxy Detection"
        accent="#C597D5"
        nested
      >
        <IPPrivacy
          key={domain}
          addresses={data?.public_addresses || []}
        />
      </DomainPanel>
    </div>
  )
}

export default NetworkIntelligence
