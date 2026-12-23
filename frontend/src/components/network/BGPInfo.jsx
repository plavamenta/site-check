import { useEffect, useRef, useState } from 'react'
import { apiRequest } from '../../api/client'
import DomainPanel from '../domain/DomainPanel'
import InfoGrid from '../domain/InfoGrid'
import ErrorNotice from '../shared/ErrorNotice'
import { useNetworkInventory } from '../../hooks/useNetworkInventory'

const STATUSES = new Set(['observed', 'not_observed', 'unavailable'])

function BGPInfo({ addresses = [], hostingDetails = [], domainLoading = false }) {
  const [selectedIP, setSelectedIP] = useState('')
  const {
    bgpReports: reports,
    setBGPReports: setReports
  } = useNetworkInventory()
  const [pending, setPending] = useState(false)
  const requestRef = useRef(null)

  const uniqueAddresses = [...new Set(addresses)]
  const currentIP = uniqueAddresses.includes(selectedIP)
    ? selectedIP
    : uniqueAddresses[0] || ''

  const current = reports[currentIP]
  const report = current?.report
  const hosting = hostingDetails.find(item => item.ip === currentIP)

  useEffect(() => () => {
    requestRef.current?.abort()
    requestRef.current = null
  }, [])

  async function checkRouting() {
    if (!currentIP || requestRef.current) return

    const ip = currentIP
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

      if (!data || data.ip !== ip || !STATUSES.has(data.status) ||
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
    <DomainPanel title="ASN & Network Prefix Information" accent="#66D9C7">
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
              disabled={pending}
              onChange={e => setSelectedIP(e.target.value)}
            >
              {uniqueAddresses.map(ip => (
                <option key={ip} value={ip}>{ip}</option>
              ))}
            </select>
            <button
              type="button"
              onClick={checkRouting}
              disabled={pending || !currentIP}
            >
              {pending ? 'Checking…' : 'Check BGP'}
            </button>
          </div>
        ) : (
          <p className="pending">
            {domainLoading ? 'Resolving IP addresses...' : 'No public IP addresses available.'}
          </p>
        )}

        {pending && <p className="pending">Retrieving BGP routing information...</p>}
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

        <p className="data-source">
          Source: RIPEstat / RIPE RIS (periodic routing snapshots).
          No hosts or network ranges are scanned.
        </p>
      </div>
    </DomainPanel>
  )
}

export default BGPInfo
