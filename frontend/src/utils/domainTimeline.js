import { normalizeIP } from './infrastructureMapping.js'

const list = value => Array.isArray(value) ? value : []
const strings = values => [...new Set(list(values).filter(v => typeof v === 'string' && v.trim()).map(v => v.trim()))].sort()
const dateOK = value => typeof value === 'string' && Number.isFinite(Date.parse(value))
const complete = status => ['ok', 'no_data'].includes(status)
const usable = report => ['ok', 'partial', 'no_data'].includes(report?.api?.status)
const FIELD_LABELS = { ipv4: 'IPv4 addresses', ipv6: 'IPv6 addresses', MX: 'Mail infrastructure (MX)', NS: 'Nameservers (NS)', CNAME: 'DNS aliases (CNAME)', provider: 'Hosting providers', asn: 'Network ASNs', issuer: 'Presented certificate issuers' }
const equal = (a,b) => JSON.stringify(a) === JSON.stringify(b)

// Only comparable observations can produce a set-change event. Missing data is
// null, whereas an explicitly successful empty set is [].
export function domainObservation(domain, report) {
  if (report?.domain !== domain || !usable(report) || !dateOK(report.api.checked_at)) return null
  const values = {}
  for (const family of ['ipv4','ipv6']) {
    values[family] = complete(report.dns_address_status?.[family]) && Array.isArray(report[family])
      ? strings(report[family].map(normalizeIP)) : null
  }
  for (const kind of ['MX','NS','CNAME']) {
    values[kind] = Array.isArray(report.dns_records?.[kind]) &&
      (!report.dns_errors?.[kind] || report.dns_errors[kind] === 'NXDOMAIN')
      ? strings(report.dns_records[kind]) : null
  }
  const ips = strings(list(report.public_addresses).map(normalizeIP))
  const hosting = list(report.hosting?.ip_details)
  const tls = list(report.endpoints)
  for (const field of ['provider','asn']) {
    const observed = ips.map(ip => hosting.find(row => normalizeIP(row?.ip) === ip && !row.error)?.[field])
    values[field] = ips.length && values.ipv4 !== null && values.ipv6 !== null && observed.every(v => typeof v === 'string' && v.trim()) ? strings(observed) : null
  }
  const issuers = ips.map(ip => {
    const ssl = tls.find(row => normalizeIP(row?.ip) === ip)?.ssl
    return ssl?.issuer_dn || ssl?.issuer
  })
  values.issuer = ips.length && values.ipv4 !== null && values.ipv6 !== null && issuers.every(v => typeof v === 'string' && v.trim()) ? strings(issuers) : null
  return { domain, at: report.api.checked_at, values }
}

export function cleanDomainObservations(data, domain) {
  const entries = list(data?.observations).filter(o => o?.domain === domain && dateOK(o.at) && o.values)
    .map(o => ({ domain, at: o.at, values: Object.fromEntries(Object.keys(FIELD_LABELS).map(key => [key, Array.isArray(o.values[key]) ? strings(o.values[key]) : null])) }))
  return { observations: [...new Map(entries.map(o => [o.at, o])).values()].sort((a,b) => Date.parse(a.at)-Date.parse(b.at)).slice(-10) }
}

export function domainTimeline(domain, dns, ct, observations) {
  const events = []
  // First-seen within the fetched evidence, never an asserted DNS migration.
  const orderedDNS = usable(dns) && dns.domain === domain ? list(dns.resolutions).filter(r => normalizeIP(r.ip) && dateOK(r.observed_at)).sort((a,b) => Date.parse(a.observed_at)-Date.parse(b.observed_at)) : []
  const seenIPs = new Set()
  for (const row of orderedDNS) {
    const ip = normalizeIP(row.ip)
    if (seenIPs.has(ip)) continue
    seenIPs.add(ip)
    events.push({ id: 'dns:' + ip, at: row.observed_at, kind: 'dns', title: 'IP address observed', after: [ip], source: 'VirusTotal passive DNS', note: 'Earliest observation in returned records; not an exact change date.' })
  }
  // Exclude descendant-only certificates. A CT log entry is not deployment.
  const orderedCT = usable(ct) && ct.domain === domain ? list(ct.certificates).filter(row => dateOK(row.logged_at) && typeof row.issuer === 'string' && row.issuer.trim() &&
    [row.common_name, ...list(row.names)].some(n => typeof n === 'string' && n.toLowerCase().replace(/\.$/,'') === domain)).sort((a,b) => Date.parse(a.logged_at)-Date.parse(b.logged_at)) : []
  const seenIssuer = new Set()
  for (const row of orderedCT) {
    if (seenIssuer.has(row.issuer)) continue
    seenIssuer.add(row.issuer)
    events.push({ id: 'ct:' + row.issuer, at: row.logged_at, kind: 'ct', title: 'Certificate issuer observed', after: [row.issuer], source: 'crt.sh · exact hostname', note: 'Earliest returned CT record for this issuer; not proof of deployment.' })
  }
  for (const [i, current] of observations.entries()) {
    if (i === 0) continue
    const previous = observations[i - 1]
    for (const [key,label] of Object.entries(FIELD_LABELS)) {
      const before = previous.values[key], after = current.values[key]
      if (before === null || after === null || equal(before, after)) continue
      events.push({ id: 'local:' + key + ':' + current.at, at: current.at, since: previous.at, kind: ['provider','asn','MX','NS','CNAME'].includes(key) ? 'infrastructure' : key === 'issuer' ? 'ct' : 'dns',
        title: label + ' changed between observations', before, after, source: 'Local SiteCheck snapshots', note: 'Observed sets differ; DNS/load balancing, coverage and provider changes can explain differences.' })
    }
  }
  return events.sort((a,b) => Date.parse(b.at)-Date.parse(a.at) || a.id.localeCompare(b.id))
}
