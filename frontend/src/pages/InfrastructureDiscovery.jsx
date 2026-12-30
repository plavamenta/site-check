import CheckAllProvider from '../context/CheckAllProvider'
import { useCheckAllStep } from '../hooks/useCheckAll'
import { useAnalysisCheck } from '../hooks/useAnalysisStatus'
import WorkspaceOverview from '../components/shared/WorkspaceOverview'
import AnalysisState from '../components/shared/AnalysisState'
import { buildCollectedHostInventory } from '../utils/hostInventory'
import { reportStatus } from '../utils/analysisStatus'
import APIOutcomeNotice from '../components/shared/APIOutcomeNotice'
import ErrorNotice from '../components/shared/ErrorNotice'
import { useState, useEffect, useContext } from 'react'
import { useNetworkInventory } from '../hooks/useNetworkInventory'
import InvestigationScope from '../components/shared/InvestigationScope'

import Subdomains from '../components/discovery/Subdomains'
import ReverseIP from '../components/discovery/ReverseIP'
import DomainPanel from '../components/domain/DomainPanel'
import { useTransferredResponse } from '../hooks/useReportTransfer'
import { getDiscovery } from '../api/discovery'
import CloudStorage from '../components/discovery/CloudStorage'
import InfrastructureGraph from '../components/discovery/InfrastructureGraph'
import { useLocalResearch } from '../hooks/useLocalResearch'
import { cleanDiscoveryResearch } from '../utils/discoveryResearch'
import { DomainInfoContext } from '../hooks/useDomainInfo'


function DiscoveryWorkspace({ domain }) {

  const reportAddresses = useTransferredResponse('/api/discovery/' + encodeURIComponent(domain))
  const [result, setResult] = useState(null)
  const [attempt, setAttempt] = useState({ count: 0, replaces: null })
  const imported = reportAddresses !== attempt.replaces ? reportAddresses : null
  function retryAddresses() {
    setResult(null)
    setAttempt(previous => ({ count: previous.count + 1, replaces: reportAddresses }))
  }
  useEffect(() => {
    if (imported) return
    const controller = new AbortController()

    async function fetchAddresses() {
      try {
        const data = await getDiscovery(domain, { signal: controller.signal, refresh: attempt.count > 0 })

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
  }, [domain, imported, attempt])

  const current = imported ? { domain, data: imported } :
    result?.domain === domain
      ? result
      : null

  const loading = !current
  const addresses = current?.data?.public_addresses || []
  useCheckAllStep('addresses', null, { retry: retryAddresses, busy: loading, skipReason: current?.error })
  useCheckAllStep('reverse', null, { enabled: Boolean(current?.error), skipReason: 'No successful public IP lookup' })
  const inventory = useNetworkInventory()
  const { discovery, manualHostnames, verification, cnameReports, discoverySources } = inventory
  const domainInfo = useContext(DomainInfoContext)
  const research = useLocalResearch('discovery', domain, { snapshots: [], marked: [], filters: [] }, data => cleanDiscoveryResearch(data, domain))
  function toggleMark(hostname) {
    research.save(previous => ({ ...previous, marked: previous.marked.includes(hostname)
      ? previous.marked.filter(name => name !== hostname) : [...previous.marked, hostname] }))
  }
  const collected = buildCollectedHostInventory(domain, manualHostnames, verification, cnameReports, discoverySources)
  const checked = collected.filter(row => row.dns)
  const resolved = checked.filter(row => row.dns.status === 'Resolved')
  const cname = collected.filter(row => row.cname)
  const dangling = cname.filter(row => row.cname.status === 'potential_dangling')
  const report = discovery?.domain === domain ? discovery.data : null
  const usableDiscovery = ['observed', 'partial', 'no_data'].includes(reportStatus(report))
  useAnalysisCheck('discovery', 'addresses', current?.data, { loading, error: current?.error, detail: current?.data ? addresses.length + ' public addresses' : null })


  return (
    <div className="infrastructure-discovery">
      <InvestigationScope />
      <APIOutcomeNotice report={current?.data} />
      {current?.error && <ErrorNotice message={current.error} />}


      <WorkspaceOverview tab="discovery" title="Infrastructure Discovery Security Overview" target={domain}
        metrics={[
          { label: 'Discovered hostnames', value: usableDiscovery ? report?.total_found : null },
          { label: 'DNS checked', value: checked.length || null },
          { label: 'Resolved hostnames', value: checked.length ? resolved.length : null },
          { label: 'Potential dangling CNAMEs', value: cname.length ? dangling.length : null, tone: dangling.length ? 'sitecheck-warning' : 'sitecheck-info' }
        ]}
        findings={dangling.map(row => ({ severity: 'Review', title: 'Potential dangling CNAME', detail: row.hostname, panel: 'discovery-subdomains' }))}
        notice="Check all verifies at most 15 visible subdomains, checks the selected public IP, and runs both storage methods. Reverse IP DNS verification and Verify all remain manual." />

      {/* ==================== SUBDOMAIN DISCOVERY ==================== */}

      <DomainPanel
        key={`subdomain-panel-${domain}`}
        anchor="discovery-subdomains" title="Discovered Subdomains"
        mountInitially
        accent="#66D9C7"
      >
        <Subdomains
          key={`subdomains-${domain}`}
          domain={domain}
          marked={research.data.marked} onMark={toggleMark}
        />
      </DomainPanel>

      <DomainPanel anchor="discovery-graph" title="Infrastructure Graph & Snapshot History" accent="#B2A0E8">
        <InfrastructureGraph scope={domain} report={report} rootData={domainInfo?.data?.domain === domain ? domainInfo.data : current?.data}
          inventory={inventory} research={research} onMark={toggleMark} />
      </DomainPanel>

      {/* ==================== REVERSE IP LOOKUP ==================== */}

      <DomainPanel
        key={`reverse-panel-${domain}`}
        anchor="discovery-reverse" title="Reverse IP Lookup"
        accent="#84B8ED"
      >
        {loading ? (
          <AnalysisState kind="loading">Resolving IP addresses…</AnalysisState>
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
        anchor="discovery-storage" title="Cloud Storage Discovery"
        accent="#F2D479"
      >
        <CloudStorage domain={domain} />
      </DomainPanel>

    </div>
  )
}

export default function InfrastructureDiscovery() {
  const { scope } = useNetworkInventory()
  return <CheckAllProvider key={scope} tab="discovery"><DiscoveryWorkspace domain={scope} /></CheckAllProvider>
}
