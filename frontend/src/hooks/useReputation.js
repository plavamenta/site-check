import { useState } from 'react'
import { apiRequest } from '../api/client'
import { getDiscovery } from '../api/discovery'

// Preserve provider metadata even when its lookup fails.
async function getReputationReport(url, errorMessage) {
  const report = await apiRequest(url, { errorMessage, keepReport: true })
  return { ...report, status: report.api.status, error: report.api.error?.message || report.error }
}

function useVirusTotal(domain, consent) {
  const [url, setUrl] = useState('https://' + domain + '/')
  const [reports, setReports] = useState({})
  const [active, setActive] = useState('domain')
  const [pending, setPending] = useState(null)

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

function useThreatFoxIP(consent) {
  const [pending, setPending] = useState(false)
  const [report, setReport] = useState(null)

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
  const threatfoxIP = useThreatFoxIP(consent)

  const checking =
    !!virusTotal.pending ||
    abuse.pending ||
    urlhaus.pending ||
    urlscan.pending ||
    threatfox.pending ||
    threatfoxIP.pending

  function checkReputation() {
    if (!consent || checking) return

    virusTotal.lookup('domain')
    abuse.lookup()
    urlhaus.lookup()
    urlscan.lookup()
    threatfox.lookup()
  }

  return { virusTotal, abuse, urlhaus, urlscan, threatfox, threatfoxIP, checking, checkReputation }
}
