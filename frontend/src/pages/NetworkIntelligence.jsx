import APIOutcomeNotice from '../components/shared/APIOutcomeNotice'
import DomainInfoProvider from '../context/DomainInfoProvider'
import InvestigationScope from '../components/shared/InvestigationScope'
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

function NetworkWorkspace({ domain, originalTarget = null }) {
  const { data, loading, error } = useDomainInfo()
  const { verification, bgpReports, hostingReports, discovery, manualHostnames, cnameReports } = useNetworkInventory()
  const scope = normalizeHostname(domain)
  const inventory = useMemo(
    () => buildHostInventory(scope, discovery?.domain === scope
      ? discovery.data?.subdomains : [], manualHostnames, verification, cnameReports),
    [scope, discovery, manualHostnames, verification, cnameReports]
  )

  const mappingRows = useMemo(
    () => buildInfrastructureRows(domain, data, verification, bgpReports, hostingReports, originalTarget),
    [domain, data, verification, bgpReports, hostingReports, originalTarget]
  )
  const exportData = buildNetworkExport(scope, mappingRows.map(row => ({ ...row, deliveryIndicators: ipDeliveryIndicators(row) })))
  const publicMappingIPs = mappingRows
    .filter(row => row.addressScope === 'Public')
    .map(row => row.ip)

  return (
    <div className="general-info network-intelligence">
      <InvestigationScope />
      <p className="panel-description">Network and IP details for the scope apex: {domain}. Mapping also includes the original target and DNS-verified hosts within this scope.</p>
      
      {loading && <p>Retrieving network information...</p>}
      {error && <ErrorNotice message={error} />}
      <APIOutcomeNotice report={data} />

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

export default function NetworkIntelligence() {
  const { scope, targetHostname } = useNetworkInventory()
  const targetInfo = useDomainInfo()
  const originalTarget = useMemo(() => ({
    hostname: targetHostname, data: targetInfo.data
  }), [targetHostname, targetInfo.data])

  if (scope === targetHostname) {
    return <NetworkWorkspace key={scope} domain={scope} />
  }

  return (
    <DomainInfoProvider key={scope} domain={scope}>
      <NetworkWorkspace domain={scope} originalTarget={originalTarget} />
    </DomainInfoProvider>
  )
}
