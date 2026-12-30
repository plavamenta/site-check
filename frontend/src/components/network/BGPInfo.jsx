import { useCheckAll, useCheckAllStep } from '../../hooks/useCheckAll'
import { useAnalysisCheck } from '../../hooks/useAnalysisStatus'
import AnalysisState from '../shared/AnalysisState'
import { reportStatus, summarizeStoredReports } from '../../utils/analysisStatus'
import { needsRetry } from '../../utils/retry'
import { useEffect, useRef, useState } from 'react'
import { useReportHydration } from '../../hooks/useReportTransfer'
import { apiRequest } from '../../api/client'
import { useNetworkInventory } from '../../hooks/useNetworkInventory'
import { normalizeIP } from '../../utils/infrastructureMapping'
import DomainPanel from '../domain/DomainPanel'
import InfoGrid from '../domain/InfoGrid'
import ErrorNotice from '../shared/ErrorNotice'
import { ExportButtons } from '../shared/ExportButtons'
import { buildBGPExport } from '../../utils/resultExport'

const STATUSES = new Set(['observed', 'not_observed', 'unavailable'])

function BGPInfo({
  addresses = [], hostingDetails = [], mappingRows = [], domainLoading = false
}) {
  const [selectedIP, setSelectedIP] = useState('')
  const batch = useCheckAll()
  const { bgpReports: reports, setBGPReports: setReports, hostingReports } = useNetworkInventory()
  const [pending, setPending] = useState(false)
  const requestRef = useRef(null)

  const uniqueAddresses = [...new Set(addresses)]
  const currentIP = uniqueAddresses.includes(selectedIP)
    ? selectedIP
    : uniqueAddresses[0] || ''
  useReportHydration(uniqueAddresses.map(ip => '/api/network/bgp/' + encodeURIComponent(ip)), values => {
    const match = values.find(raw => raw?.ip && uniqueAddresses.includes(normalizeIP(raw.ip)))
    if (match) setSelectedIP(normalizeIP(match.ip))
  }, pending)
  // Retry goes to the address that failed, not merely the selected one.
  const failedIP = uniqueAddresses.find(ip => reports[ip] && needsRetry(reportStatus(reports[ip].report, { error: reports[ip].error })))
  function retryRouting() {
    const ip = failedIP || currentIP
    setSelectedIP(ip)
    return checkRouting(ip)
  }
  useCheckAllStep('bgp', () => checkRouting(), { retry: failedIP ? retryRouting : null, busy: pending || domainLoading, skipReason: !currentIP ? 'No public IP available' : null })

  // Mapping rows already join root and DNS-verified subdomain names by
  // exact IP. Do not treat the BGP prefix as hostname ownership evidence.
  const hostnamesByIP = new Map(mappingRows.map(row => [normalizeIP(row.ip), row.hostnames]))
  const currentHostnames = hostnamesByIP.get(currentIP) || []

  function addressLabel(ip) {
    const names = hostnamesByIP.get(ip) || []
    return names.length
      ? `${ip} — ${names[0]}${names.length > 1 ? ` (+${names.length - 1})` : ''}`
      : ip
  }

  const current = reports[currentIP]
  const report = current?.report
  useAnalysisCheck('network', 'bgp', null, { ...summarizeStoredReports(Object.fromEntries(uniqueAddresses.map(ip => [ip, reports[ip] || undefined]))),
    ...(pending ? { status: 'checking' } : {}) })
  const enriched = hostingReports[currentIP]?.report
  const hosting = enriched && normalizeIP(enriched.ip) === currentIP && !enriched.error
    ? enriched : hostingDetails.find(item => normalizeIP(item.ip) === currentIP)

  useEffect(() => () => {
    requestRef.current?.abort()
    requestRef.current = null
  }, [])

  async function checkRouting(ip = currentIP) {
    if (!ip || requestRef.current) return

    const controller = new AbortController()
    requestRef.current = controller
    setPending(true)
    setReports(previous => ({ ...previous, [ip]: null }))

    try {
      const data = await apiRequest(
        `/api/network/bgp/${encodeURIComponent(ip)}`,
        {
          signal: controller.signal,
          errorMessage: 'BGP lookup failed'
        }
      )

      if (!data || normalizeIP(data.ip) !== ip || !STATUSES.has(data.status) ||
          !Array.isArray(data.origin_asns) ||
          (data.status === 'observed' && (
            typeof data.prefix !== 'string' || !data.origin_asns.length
          ))) {
        throw new Error('Backend returned an unexpected routing result.')
      }

      if (!controller.signal.aborted && requestRef.current === controller) {
        setReports(previous => ({ ...previous, [ip]: { report: data } }))
      }
    } catch (err) {
      if (!controller.signal.aborted && requestRef.current === controller) {
        setReports(previous => ({
          ...previous,
          [ip]: { error: err.message || 'BGP lookup failed.' }
        }))
      }
    } finally {
      if (requestRef.current === controller) {
        requestRef.current = null
        setPending(false)
      }
    }
  }

  const exportData = buildBGPExport(currentIP, report, currentHostnames, hosting)

  const fields = report?.status === 'observed' ? [
    { label: 'IP Address', value: report.ip },
    { label: 'BGP Prefix', value: report.prefix },
    { label: 'Address Family', value: `IPv${report.address_family}` },
    { label: 'Origin ASN(s)', value: report.origin_asns.join(', ') },
    { label: 'Prefix Length', value: `/${report.prefix_length}` },
    { label: 'Addresses in Prefix', value: report.address_count },
    { label: 'IPinfo ASN', value: hosting?.asn || 'Not available' },
    { label: 'IPinfo Provider', value: hosting?.provider || 'Not available' },
    { label: 'Observed Origins', value: report.origin_asns.length }
  ] : []

  return (
    <DomainPanel anchor="network-bgp" title="ASN & Network Prefix Information" accent="#66D9C7">
      <div className="domain-inner-content">
        <p className="panel-description">
          View the BGP prefix and origin autonomous systems observed
          for a selected public IP address.
        </p>

        {uniqueAddresses.length > 0 ? (
          <div className="privacy-controls">
            <select
              aria-label="Select IP for BGP lookup"
              value={currentIP}
              disabled={pending || batch?.running}
              onChange={e => setSelectedIP(e.target.value)}
            >
              {uniqueAddresses.map(ip => (
                <option key={ip} value={ip}>{addressLabel(ip)}</option>
              ))}
            </select>
            <button
              type="button"
              onClick={checkRouting}
              disabled={pending || batch?.running || !currentIP}
            >
              {pending ? 'Checking…' : 'Check BGP'}
            </button>
          </div>
        ) : (
          <p className="pending">
            {domainLoading ? 'Resolving IP addresses...' : 'No public IP addresses available.'}
          </p>
        )}

        {currentIP && (
          <div className="info-card" style={{ marginBottom: '16px', overflowWrap: 'anywhere' }}>
            <span>Associated hostnames · {currentIP}</span>
            <strong>{currentHostnames.slice(0, 3).join(', ') || 'No verified hostname association'}</strong>
            {currentHostnames.length > 3 && (
              <details>
                <summary>{currentHostnames.length - 3} more hostnames</summary>
                {currentHostnames.slice(3).map(name => <div key={name}>{name}</div>)}
              </details>
            )}
          </div>
        )}

        {pending && <AnalysisState kind="loading">Retrieving BGP routing information…</AnalysisState>}
        {current?.error && <ErrorNotice message={current.error} />}

        {report?.status === 'unavailable' && (
          <ErrorNotice message={report.error || 'Routing information unavailable.'} />
        )}

        {report?.status === 'not_observed' && (
          <p className="pending">No matching routing information was reported by RIPE RIS.</p>
        )}

        {report?.status === 'observed' && (
          <>
            <span className="dns-status-badge dns-resolved">BGP prefix observed</span>
            <InfoGrid fields={fields} />
            {report.origin_asns.length > 1 && (
              <p className="data-source">
                Multiple origin ASNs observed. This can have legitimate
                operational causes and does not by itself indicate a routing incident.
              </p>
            )}
            <p className="data-source">
              Prefix size counts addresses in the block, not reachable hosts.
              Routing origin and IPinfo provider are separate observations.
            </p>
          </>
        )}

        {report && (
          <p className="data-source">
            Checked: {new Date(report.checked_at).toLocaleString()}
            {' · '}Cache: {report.cache_ttl / 60} min
          </p>
        )}

        {currentIP && (
          <ExportButtons name={currentIP + '-asn-prefix'}
            data={exportData.json} rows={exportData.csv} disabled={!report || pending} />
        )}

        <p className="data-source">
          Source: RIPEstat / RIPE RIS (periodic routing snapshots).
          No hosts or network ranges are scanned.
        </p>
      </div>
    </DomainPanel>
  )
}

export default BGPInfo
