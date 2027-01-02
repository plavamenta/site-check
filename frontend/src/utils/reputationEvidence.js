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

const STATES = {
  no_data: 'No data',
  unavailable: 'Unavailable',
  blocked: 'Access blocked',
  rate_limited: 'Rate limited',
  error: 'Lookup failed',
  partial: 'Partial result'
}

export function summarizeProvider(provider, report) {
  if (!report) return ['—', 'Not checked']
  if (!isUsableReport(report)) {
    const status = report.api?.status || report.status
    if (provider === 'threatfox' && report.provider_status === 'illegal_search_term' && status === 'blocked') {
      return ['No verdict', 'Search term rejected']
    }
    if (status === 'no_data' && report.error) return [report.error, 'Not checked']
    return [
      status === 'no_data' ? 'No matching records' : '—',
      status === 'unavailable' && report.api?.error?.code === 'NOT_CONFIGURED'
        ? 'Not configured' : STATES[status] || 'Lookup failed'
    ]
  }

  let result, status
  switch (provider) {
    case 'virustotal': {
      const stats = report.stats || {}
      const flagged = (stats.malicious || 0) + (stats.suspicious || 0)
      const evaluated = (stats.harmless || 0) + (stats.undetected || 0) + flagged
      result = flagged + ' / ' + report.total_engines + ' flagged'
      status = flagged > 0 ? 'Flagged' : evaluated > 0 ? 'No detections' : 'Inconclusive'
      break
    }
    case 'abuseipdb':
      result = typeof report.abuse_confidence_score === 'number'
        ? report.abuse_confidence_score + '% abuse confidence' : 'Score unavailable'
      status = report.total_reports > 0 ? 'Reports found' : report.total_reports === 0 ? 'No reports' : 'Unknown'
      break
    case 'urlhaus':
      result = (report.url_count ?? 'Unknown number of') + ' recorded URLs'
      status = 'Listed'
      break
    case 'urlscan':
      result = (report.total_scans == null ? 'Count unavailable' : report.total_scans +
        (report.total_capped ? '+' : '') + ' scans') +
        (report.malicious_count > 0 ? ' · ' + report.malicious_count + ' flagged (returned)' : '')
      status = report.malicious_count > 0 ? 'Flagged scans' : 'Historical scans'
      break
    case 'threatfox':
      result = report.returned_count + ' matching IOC records'
      status = report.returned_count > 0 ? 'Listed indicators' : 'Inconclusive'
      break
    default:
      return ['—', 'Unknown']
  }
  return [result, (report.api?.status || report.status) === 'partial' ? 'Partial · ' + status : status]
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
  } else if (type === 'Hash') {
    if (!/^(?:[a-f\d]{32}|[a-f\d]{40}|[a-f\d]{64})$/i.test(raw)) return ''
    return raw.toLowerCase()
  } else {
    return ''
  }
  return raw.replaceAll('.', '[.]')
}

export function threatCategories(values) {
  const categories = new Set()
  for (const value of values.flat(Infinity)) {
    if (typeof value !== 'string') continue
    const text = value.toLowerCase()
    if (/phish|credential.?theft/.test(text)) categories.add('Phishing')
    if (/malware|malicious.?software|trojan|ransomware|botnet|payload.?delivery/.test(text)) categories.add('Malware')
    if (/(^|[^a-z0-9])c[2c]([^a-z0-9]|$)|command.and.control|botnet.?cc/.test(text)) categories.add('C2')
    if (/spam|abuse|scanner|brute.?force|exploit|fraud/.test(text)) categories.add('Other')
  }
  return [...categories].sort()
}

export function evidenceAge(at, now = Date.now()) {
  const stamp = Date.parse(at)
  if (!Number.isFinite(stamp) || stamp > now) return { label: 'Unknown', bucket: 'unknown' }
  const days = Math.floor((now - stamp) / 86400000)
  return { label: days === 0 ? 'Today' : days + 'd ago', bucket: days <= 7 ? 'recent' : days <= 30 ? 'older' : 'historical' }
}

export function collectRelatedIndicators({ virusTotal, abuse, urlhaus, urlscan, threatfox, manual = [], history = [] }) {
  const rows = new Map()
  function historic(prefix) {
    return history.filter(item => item.base_key?.startsWith('reputation:' + prefix) &&
      ['ok', 'partial'].includes(item.provider_status))
      .map(item => ({ ...item.data, status: item.provider_status, target: item.provider_target || item.data?.target }))
  }
  function add(type, value, source, detail, at, flagged = false, categories = [], relation = 'direct') {
    const indicator = defangedIndicator(type, value)
    if (!indicator) return
    const key = type + ':' + indicator
    if (!rows.has(key)) rows.set(key, { type, indicator, sources: new Set(), evidence: new Map() })
    const row = rows.get(key)
    row.sources.add(source)
    const evidenceKey = source + ':' + detail + ':' + relation + (flagged ? ':' + (evidenceDate(at) || 'unknown') : '')
    const previous = row.evidence.get(evidenceKey)
    const event = evidenceDate(at)
    if (!previous || (event || '') > (previous.at || '')) {
      row.evidence.set(evidenceKey, { source, detail, at: event, flagged, categories, relation: type === 'URL' ? 'redacted URL' : relation })
    }
  }

  for (const report of [...Object.values(virusTotal || {}), ...historic('virustotal-')]) {
    if (!isUsableReport(report)) continue
    const flagged = (report.stats?.malicious || 0) + (report.stats?.suspicious || 0) > 0
    add(report.kind === 'url' ? 'URL' : 'Domain', report.target, 'VirusTotal',
      flagged ? 'Target analysis flagged' : 'Target analysis', report.last_analysis_date, flagged, flagged ? threatCategories([Object.values(report.categories || {}), report.tags || [], (report.engines || []).filter(r => ['malicious', 'suspicious'].includes(r.category)).map(r => r.result)]) : [])
    add('URL', report.final_url, 'VirusTotal', 'Observed final URL of analyzed target', report.last_analysis_date, false, [], 'associated')
  }

  for (const abuseReport of [abuse, ...historic('abuse')]) {
    if (!isUsableReport(abuseReport)) continue
    add('IP', abuseReport.ip, 'AbuseIPDB',
      abuseReport.total_reports > 0 ? 'IP has reported abuse' : 'IP reputation lookup',
      abuseReport.last_reported_at, abuseReport.total_reports > 0, abuseReport.total_reports > 0 ? ['Other'] : [])
  }

  for (const report of [urlhaus, ...historic('urlhaus')]) {
    if (!isUsableReport(report)) continue
    for (const row of report.urls || []) {
      add('URL', row.url, 'URLhaus', 'Listed URL' + (row.status ? ' (' + row.status + ')' : ''),
        row.date_added, true, threatCategories([row.threat, row.tags || [], 'malware']))
    }
  }

  for (const report of [urlscan, ...historic('urlscan')]) {
    if (!isUsableReport(report)) continue
    for (const row of report.scans || []) {
      const flagged = row.malicious === true
      add(normalizeIP(row.hostname) ? 'IP' : 'Domain', row.hostname, 'urlscan.io',
        flagged ? 'Page in flagged scan' : 'Public scan page', row.scanned_at, flagged, threatCategories([row.categories || [], row.tags || []]), 'associated')
      // Even a malicious page verdict is not an IP verdict.
      add('IP', row.ip, 'urlscan.io',
        flagged ? 'IP observed in flagged page scan (not an IP verdict)' : 'IP observed in public scan',
        row.scanned_at, false, [], 'associated')
    }
  }

  for (const report of [...Object.values(threatfox || {}), ...historic('threatfox')]) {
    if (!isUsableReport(report)) continue
    for (const row of report.iocs || []) {
      const type = { domain: 'Domain', 'ip:port': 'IP:Port', url: 'URL' }[row.ioc_type]
      add(type, row.indicator, 'ThreatFox',
        ['Reported IOC', row.threat_type, row.malware,
          row.last_seen ? 'last seen' : row.first_seen ? 'first seen' : null].filter(Boolean).join(' · '),
        row.last_seen || row.first_seen, true, threatCategories([row.threat_type, row.malware, row.tags || []]))
    }
  }

  for (const observation of manual) {
    if (!['ok', 'partial'].includes(observation.provider_status)) continue
    const report = observation.data || {}
    if (report.lookup_kind !== 'hash' || report.provider !== 'VirusTotal') continue
    const flagged = (report.metrics?.malicious || 0) + (report.metrics?.suspicious || 0) > 0
    add('Hash', report.value, report.provider, flagged ? 'Hash analysis flagged' : 'Hash analysis',
      report.event_at, flagged)
  }
  return [...rows.values()].map(row => {
    const evidence = [...row.evidence.values()].sort((a, b) => (b.at || '').localeCompare(a.at || ''))
    const flagged = evidence.filter(item => item.flagged)
    return { ...row, sources: [...row.sources].sort(), evidence,
      categories: [...new Set(flagged.flatMap(item => item.categories))].sort(),
      flaggedProviders: [...new Set(flagged.map(item => item.source))].sort(),
      directProviders: [...new Set(flagged.filter(item => item.relation === 'direct').map(item => item.source))].sort(),
      lastFlagged: newestEvidence(flagged.map(item => item.at)),
      latest: newestEvidence(evidence.map(item => item.at)) }
  }).sort((a, b) => (b.latest || '').localeCompare(a.latest || '') || a.indicator.localeCompare(b.indicator))
}
