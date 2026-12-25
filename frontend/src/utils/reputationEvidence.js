import { formatDateTime } from './formatters.js'
import { isHostname } from './analysisTarget.js'

// Provider observations carry their own time. Never substitute API checked_at.
export function evidenceDate(value) {
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || value <= 0) return null
    const date = new Date(value * 1000)
    return Number.isFinite(date.getTime()) ? date.toISOString() : null
  }
  if (typeof value !== 'string') return null
  let time = value.trim().replace(/ UTC$/, 'Z').replace(' ', 'T')
  if (/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?$/.test(time)) time += 'Z'
  if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/.test(time)) return null
  const date = new Date(time)
  return Number.isFinite(date.getTime()) ? date.toISOString() : null
}

export function newestEvidence(values) {
  return values.map(evidenceDate).filter(Boolean).sort().at(-1) || null
}

export function formatEvidenceDate(value) {
  return formatDateTime(evidenceDate(value), { utc: true, compact: true, fallback: '—' })
}

export function isUsableReport(report) {
  return ['ok', 'partial'].includes(report?.api?.status || report?.status)
}

export function providerEvents(provider, report) {
  if (!isUsableReport(report)) return []
  const field = (label, value) => ({ label, at: evidenceDate(value) })
  if (provider === 'virustotal') {
    const flagged = (report.stats?.malicious || 0) + (report.stats?.suspicious || 0)
    return [field(flagged > 0 ? 'Last analysis (flagged)' : 'Last analysis', report.last_analysis_date)]
  }
  if (provider === 'abuseipdb') {
    return [field('Last abuse report', report.last_reported_at)]
  }
  if (provider === 'urlhaus') {
    return [field('Latest listing (returned)', newestEvidence((report.urls || []).map(row => row.date_added)))]
  }
  if (provider === 'urlscan') {
    const scans = report.scans || []
    return [
      field('Latest scan (returned)', newestEvidence(scans.map(row => row.scanned_at))),
      field('Latest flagged scan (returned)', newestEvidence(scans.filter(row => row.malicious === true).map(row => row.scanned_at)))
    ]
  }
  if (provider === 'threatfox') {
    return [
      field('Latest IOC last seen (returned)', newestEvidence((report.iocs || []).map(row => row.last_seen))),
      field('Latest IOC first seen (returned)', newestEvidence((report.iocs || []).map(row => row.first_seen)))
    ]
  }
  return []
}

function rawText(value) {
  if (typeof value !== 'string' || value.length > 4096) return ''
  return value.replaceAll('[.]', '.').trim()
}

function normalizeIP(value) {
  const raw = rawText(value)
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(raw) &&
      raw.split('.').every(part => String(Number(part)) === part && Number(part) <= 255)) return raw
  if (!raw.includes(':') || /[%\s/@?#]/.test(raw)) return ''
  try {
    const host = new URL('http://[' + raw.replace(/^\[|\]$/g, '') + ']/').hostname
    return host.slice(1, -1)
  } catch {
    return ''
  }
}

// Keep URLs inert, redact credentials/query/fragment and avoid repeated defanging.
// Parsing here does not navigate or fetch an indicator.
export function defangedIndicator(type, value) {
  let raw = rawText(value)
  if (!raw) return ''
  if (type === 'Domain') {
    raw = raw.toLowerCase().replace(/\.$/, '')
    if (!isHostname(raw)) return ''
  } else if (type === 'IP') {
    raw = normalizeIP(raw)
  } else if (type === 'IP:Port') {
    const match = raw.match(/^(?:\[([^\]]+)\]|([^:]+)):(\d{1,5})$/)
    if (!match || Number(match[3]) < 1 || Number(match[3]) > 65535) return ''
    const ip = normalizeIP(match[1] || match[2])
    if (!ip) return ''
    raw = (ip.includes(':') ? '[' + ip + ']' : ip) + ':' + Number(match[3])
  } else if (type === 'URL') {
    try {
      const parsed = new URL(raw.replace(/^hxxps?:/i, scheme => scheme.toLowerCase().replace('hxxp', 'http')))
      if (!['https:', 'http:'].includes(parsed.protocol) || !parsed.hostname) return ''
      raw = parsed.protocol.replace('http', 'hxxp') + '//' + parsed.host + parsed.pathname
    } catch {
      return ''
    }
  } else {
    return ''
  }
  return raw.replaceAll('.', '[.]')
}

export function collectRelatedIndicators({ virusTotal, abuse, urlhaus, urlscan, threatfox }) {
  const rows = new Map()
  function add(type, value, source, detail, at, flagged = false) {
    const indicator = defangedIndicator(type, value)
    if (!indicator) return
    const key = type + ':' + indicator
    if (!rows.has(key)) rows.set(key, { type, indicator, sources: new Set(), evidence: new Map() })
    const row = rows.get(key)
    row.sources.add(source)
    const evidenceKey = source + ':' + detail
    const previous = row.evidence.get(evidenceKey)
    const event = evidenceDate(at)
    if (!previous || (event || '') > (previous.at || '')) {
      row.evidence.set(evidenceKey, { source, detail, at: event, flagged })
    }
  }

  for (const report of Object.values(virusTotal || {})) {
    if (!isUsableReport(report)) continue
    const flagged = (report.stats?.malicious || 0) + (report.stats?.suspicious || 0) > 0
    add(report.kind === 'url' ? 'URL' : 'Domain', report.target, 'VirusTotal',
      flagged ? 'Target analysis flagged' : 'Target analysis', report.last_analysis_date, flagged)
    add('URL', report.final_url, 'VirusTotal', 'Observed final URL of analyzed target', report.last_analysis_date)
  }

  if (isUsableReport(abuse)) {
    add('IP', abuse.ip, 'AbuseIPDB',
      abuse.total_reports > 0 ? 'IP has reported abuse' : 'IP reputation lookup',
      abuse.last_reported_at, abuse.total_reports > 0)
  }

  if (isUsableReport(urlhaus)) {
    for (const row of urlhaus.urls || []) {
      add('URL', row.url, 'URLhaus', 'Listed URL' + (row.status ? ' (' + row.status + ')' : ''),
        row.date_added, true)
    }
  }

  if (isUsableReport(urlscan)) {
    for (const row of urlscan.scans || []) {
      const flagged = row.malicious === true
      add(normalizeIP(row.hostname) ? 'IP' : 'Domain', row.hostname, 'urlscan.io',
        flagged ? 'Page in flagged scan' : 'Public scan page', row.scanned_at, flagged)
      // Even a malicious page verdict is not an IP verdict.
      add('IP', row.ip, 'urlscan.io',
        flagged ? 'IP observed in flagged page scan (not an IP verdict)' : 'IP observed in public scan',
        row.scanned_at)
    }
  }

  for (const report of Object.values(threatfox || {})) {
    if (!isUsableReport(report)) continue
    for (const row of report.iocs || []) {
      const type = { domain: 'Domain', 'ip:port': 'IP:Port', url: 'URL' }[row.ioc_type]
      add(type, row.indicator, 'ThreatFox',
        ['Reported IOC', row.threat_type, row.malware,
          row.last_seen ? 'last seen' : row.first_seen ? 'first seen' : null].filter(Boolean).join(' · '),
        row.last_seen || row.first_seen, true)
    }
  }

  return [...rows.values()].map(row => {
    const evidence = [...row.evidence.values()].sort((a, b) => (b.at || '').localeCompare(a.at || ''))
    return { ...row, sources: [...row.sources].sort(), evidence, latest: newestEvidence(evidence.map(item => item.at)) }
  }).sort((a, b) => (b.latest || '').localeCompare(a.latest || '') || a.indicator.localeCompare(b.indicator))
}
