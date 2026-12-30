import CheckAllProvider from '../context/CheckAllProvider'
import { useCheckAllStep } from '../hooks/useCheckAll'
import { useAnalysisCheck } from '../hooks/useAnalysisStatus'
import WorkspaceOverview from '../components/shared/WorkspaceOverview'
import AnalysisState from '../components/shared/AnalysisState'
import { lastAnalysisTime, reportStatus } from '../utils/analysisStatus'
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
import { buildCollectedHostInventory, normalizeHostname } from '../utils/hostInventory'
import BGPInfo from '../components/network/BGPInfo'
import InfrastructureMapping from '../components/network/InfrastructureMapping'

import { ipDeliveryIndicators } from '../utils/deliveryIndicators'
import { buildNetworkExport } from '../utils/resultExport'

function NetworkWorkspace({ domain, originalTarget = null }) {
  const { data, loading, error, retry } = useDomainInfo()
  useCheckAllStep('base', null, { retry, busy: loading, skipReason: error || (!loading && !data ? 'No network data available' : null) })
  const { verification, bgpReports, hostingReports, manualHostnames, cnameReports, discoverySources } = useNetworkInventory()
  const scope = normalizeHostname(domain)
  const inventory = useMemo(
    () => buildCollectedHostInventory(scope, manualHostnames, verification, cnameReports, discoverySources),
    [scope, manualHostnames, verification, cnameReports, discoverySources]
  )

  const mappingRows = useMemo(
    () => buildInfrastructureRows(domain, data, verification, bgpReports, hostingReports, originalTarget),
    [domain, data, verification, bgpReports, hostingReports, originalTarget]
  )
  const exportData = buildNetworkExport(scope, mappingRows.map(row => ({ ...row, deliveryIndicators: ipDeliveryIndicators(row) })))
  const publicMappingIPs = mappingRows
    .filter(row => row.addressScope === 'Public')
    .map(row => row.ip)

  const bgpObserved = publicMappingIPs.filter(ip => bgpReports[ip]?.report?.status === 'observed')
  useAnalysisCheck('network', 'base', data, { loading, error })
  useAnalysisCheck('network', 'mapping', null, {
    status: loading ? 'checking' : mappingRows.length ? (error || data?.api?.status === 'partial' ? 'partial' : 'observed') : error ? 'error' : data?.api?.status === 'ok' || data?.api?.status === 'no_data' ? 'no_data' : data ? reportStatus(data) : 'not_checked',
    checkedAt: lastAnalysisTime(data?.api?.checked_at, inventory.map(row => row.dns?.verified_at || row.dns?.checked_at)),
    detail: mappingRows.length ? mappingRows.length + ' mapped addresses' : null
  })
  return (
    <div className="general-info network-intelligence">
      <InvestigationScope />
      <p className="panel-description">Network and IP details for the scope apex: {domain}. Mapping also includes the original target and DNS-verified hosts within this scope.</p>
      
      {loading && <AnalysisState kind="loading">Retrieving network information…</AnalysisState>}
      {error && <ErrorNotice message={error} />}
      <APIOutcomeNotice report={data} />

      <WorkspaceOverview tab="network" title="Network Intelligence Security Overview" target={domain}
        metrics={[
          { label: 'Mapped IP addresses', value: mappingRows.length || (data?.api?.status === 'ok' || data?.api?.status === 'no_data' ? 0 : null) },
          { label: 'Public addresses', value: mappingRows.length ? publicMappingIPs.length : null },
          { label: 'Mapped hostnames', value: mappingRows.length ? new Set(mappingRows.flatMap(row => row.hostnames)).size : null },
          { label: 'IPs with BGP observations', value: publicMappingIPs.some(ip => bgpReports[ip]?.report) ? bgpObserved.length : null }
        ]}
        notice="Check all uses the selected public IP and one infrastructure enrichment batch (up to 10 IPs). Routing, hosting and privacy observations are not vulnerability confirmations." />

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
        anchor="network-privacy" title="Network Privacy & Proxy Detection"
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
    return <CheckAllProvider key={scope} tab="network"><NetworkWorkspace domain={scope} /></CheckAllProvider>
  }

  return (
    <DomainInfoProvider key={scope} domain={scope}>
      <CheckAllProvider tab="network"><NetworkWorkspace domain={scope} originalTarget={originalTarget} /></CheckAllProvider>
    </DomainInfoProvider>
  )
}
