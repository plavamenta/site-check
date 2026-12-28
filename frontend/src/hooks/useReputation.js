import { useState } from 'react'
import { useReportRun } from './useReportRun'
import { useReportHydration, useTransferredResponse } from './useReportTransfer'
import { apiRequest } from '../api/client'
import { getDiscovery } from '../api/discovery'

const providerReport = report => ({ ...report, status: report.api.status, error: report.api.error?.message || report.error })

// Preserve provider metadata even when its lookup fails.
async function getReputationReport(url, errorMessage) {
  const report = await apiRequest(url, { errorMessage, keepReport: true })
  return providerReport(report)
}

function useVirusTotal(domain, consent) {
  const [url, setUrl] = useState('https://' + domain + '/')
  const [reports, setReports] = useState({})
  const [active, setActive] = useState('domain')
  const [pending, setPending] = useState(null)

  const transferred = useReportRun()?.transfer
  const reportURL = transferred?.domain === domain ? transferred.targetURL : null
  const base = '/api/reputation/virustotal/' + encodeURIComponent(domain)
  useReportHydration([base, reportURL ? base + '?' + new URLSearchParams({ url: reportURL }) : null], ([domainReport, urlReport]) => {
    if (urlReport) setUrl(reportURL)
    setReports(previous => ({ ...previous, ...(domainReport ? {domain: providerReport(domainReport)} : {}),
      ...(urlReport ? {url: providerReport(urlReport)} : {}) }))
  }, Boolean(pending))
  async function lookup(kind, refresh = false) {
    if (pending || !consent) return

    const targetURL = refresh
      ? reports.url?.target || url.trim()
      : url.trim()

    setActive(kind)
    setPending(kind)
    setReports(previous => ({
      ...previous,
      [kind]: null
    }))

    try {
      const params = new URLSearchParams()

      if (kind === 'url') {
        params.set('url', targetURL)
      }

      if (refresh) {
        params.set('refresh', 'true')
      }

      const query = params.size ? '?' + params.toString() : ''

      const data = await getReputationReport(
        `/api/reputation/virustotal/${encodeURIComponent(domain)}${query}`,
        'Lookup failed'
      )

      setReports(previous => ({
        ...previous,
        [kind]: data
      }))
    } catch (err) {
      setReports(previous => ({
        ...previous,
        [kind]: { status: err.apiStatus || 'error', error: err.message }
      }))
    } finally {
      setPending(null)
    }
  }

  return { url, setUrl, reports, active, setActive, pending, lookup }
}

function useAbuseIPDB(domain, consent) {
  const [pending, setPending] = useState(false)
  const [addresses, setAddresses] = useState([])
  const [selectedIP, setSelectedIP] = useState('')
  const [report, setReport] = useState(null)

  const importedAddresses = useTransferredResponse('/api/discovery/' + encodeURIComponent(domain))?.public_addresses || []
  const importedIP = importedAddresses[0]
  useReportHydration(['/api/discovery/' + encodeURIComponent(domain)], ([data]) => {
    if (Array.isArray(data?.public_addresses)) {
      setAddresses(data.public_addresses)
      setSelectedIP(previous => data.public_addresses.includes(previous) ? previous : data.public_addresses[0] || '')
    }
  }, pending)
  useReportHydration([importedIP ? '/api/reputation/abuseipdb/' + encodeURIComponent(importedIP) : null], ([data]) => {
    if (data) { setAddresses(importedAddresses); setSelectedIP(importedIP); setReport(providerReport(data)) }
  }, pending)
  async function lookup(ip = '', refresh = false) {
    if (pending || !consent) return

    setPending(true)
    setReport(null)

    try {
      let target = ip

      if (!target) {
        const data = await getDiscovery(domain, { refresh })

        const ips = [...new Set(data.public_addresses || [])]
        setAddresses(ips)

        target = ips.includes(selectedIP) ? selectedIP : ips[0]

        if (!target) {
          setSelectedIP('')
          setReport({
            status: 'no_data',
            error: 'No public IP addresses found'
          })
          return
        }
      }

      setSelectedIP(target)

      const data = await getReputationReport(
        `/api/reputation/abuseipdb/${encodeURIComponent(target)}${refresh ? '?refresh=true' : ''}`,
        'AbuseIPDB lookup failed'
      )

      setReport(data)
    } catch (err) {
      setReport({ status: err.apiStatus || 'error', error: err.message })
    } finally {
      setPending(false)
    }
  }

  return { report, pending, addresses, selectedIP, setSelectedIP, lookup }
}

function useDomainProvider(domain, consent, provider, errorMessage) {
  const [report, setReport] = useState(null)
  const [pending, setPending] = useState(false)

  useReportHydration(['/api/reputation/' + provider + '/' + encodeURIComponent(domain)], ([data]) => {
    if (data) setReport(providerReport(data))
  }, pending)
  async function lookup(refresh = false) {
    if (pending || !consent) return

    setPending(true)
    setReport(null)

    try {
      const data = await getReputationReport(
        `/api/reputation/${provider}/${encodeURIComponent(domain)}${refresh ? '?refresh=true' : ''}`,
        errorMessage
      )

      setReport(data)
    } catch (err) {
      setReport({ status: err.apiStatus || 'error', error: err.message })
    } finally {
      setPending(false)
    }
  }

  return { report, pending, lookup }
}

function useThreatFoxIP(domain, consent) {
  const [pending, setPending] = useState(false)
  const [report, setReport] = useState(null)

  const importedIP = useTransferredResponse('/api/discovery/' + encodeURIComponent(domain))?.public_addresses?.[0]
  useReportHydration([importedIP ? '/api/reputation/threatfox/' + encodeURIComponent(importedIP) : null], ([data]) => {
    if (data) setReport(providerReport(data))
  }, pending)
  async function lookup(ip, refresh = false) {
    if (!ip || pending || !consent) return
    setPending(true)
    setReport(null)
    try {
      setReport(await getReputationReport(
        `/api/reputation/threatfox/${encodeURIComponent(ip)}${refresh ? '?refresh=true' : ''}`,
        'ThreatFox IP lookup failed'
      ))
    } catch (err) {
      setReport({ target: ip, status: err.apiStatus || 'error', error: err.message })
    } finally {
      setPending(false)
    }
  }

  return { report, pending, lookup }
}

export function useReputation(domain, consent) {
  const virusTotal = useVirusTotal(domain, consent)
  const abuse = useAbuseIPDB(domain, consent)

  const urlhaus = useDomainProvider(
    domain,
    consent,
    'urlhaus',
    'URLhaus lookup failed'
  )

  const urlscan = useDomainProvider(
    domain,
    consent,
    'urlscan',
    'urlscan.io lookup failed'
  )

  const threatfox = useDomainProvider(domain, consent, 'threatfox', 'ThreatFox lookup failed')
  const threatfoxIP = useThreatFoxIP(domain, consent)

  const checking =
    !!virusTotal.pending ||
    abuse.pending ||
    urlhaus.pending ||
    urlscan.pending

  function checkReputation() {
    if (!consent || checking) return

    virusTotal.lookup('domain')
    abuse.lookup()
    urlhaus.lookup()
    urlscan.lookup()
    // ThreatFox is an optional, separately initiated IOC lookup.
  }

  return { virusTotal, abuse, urlhaus, urlscan, threatfox, threatfoxIP, checking, checkReputation }
}
