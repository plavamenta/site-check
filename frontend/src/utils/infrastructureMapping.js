function array(value) {
  return Array.isArray(value) ? value : []
}

function normalizeHostname(value) {
  return typeof value === 'string'
    ? value.trim().toLowerCase().replace(/\.$/, '')
    : ''
}

// DNS and BGP APIs normally return canonical IP strings. Normalize alternate
// IPv6 spellings for exact-IP joins without contacting a host.
export function normalizeIP(value) {
  if (typeof value !== 'string') return ''
  const ip = value.trim().toLowerCase()

  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(ip)) {
    const parts = ip.split('.')
    if (parts.some(part =>
      Number(part) > 255 || (part.length > 1 && part.startsWith('0'))
    )) return ''
    return parts.join('.')
  }

  if (!ip.includes(':') || !/^[0-9a-f:.]+$/.test(ip)) return ''

  try {
    const hostname = new URL(`http://[${ip}]/`).hostname
    return hostname.startsWith('[') && hostname.endsWith(']')
      ? hostname.slice(1, -1)
      : ''
  } catch {
    return ''
  }
}

function unique(values) {
  return [...new Set(values.filter(Boolean))]
}

function sorted(values) {
  return unique(values).sort((a, b) => a.localeCompare(b, 'en', { numeric: true }))
}

function ipSet(value) {
  return new Set(array(value).map(normalizeIP).filter(Boolean))
}

export function buildInfrastructureRows(domain, domainData, verification, bgpReports, hostingReports = {}, originalTarget = null) {
  const scope = normalizeHostname(domain)
  if (!scope) return []

  const rows = new Map()

  function addAddresses(hostname, addresses, publicAddresses, partial = false) {
    if (hostname !== scope && !hostname.endsWith('.' + scope)) return

    const publicIPs = ipSet(publicAddresses)
    const hasClassification = Array.isArray(publicAddresses)

    for (const rawIP of addresses) {
      const ip = normalizeIP(rawIP)
      if (!ip) continue

      if (!rows.has(ip)) {
        rows.set(ip, {
          ip,
          hostnames: new Set(),
          partialHostnames: new Set(),
          scopes: new Set()
        })
      }

      const row = rows.get(ip)
      row.hostnames.add(hostname)
      if (partial) row.partialHostnames.add(hostname)

      if (hasClassification) {
        row.scopes.add(publicIPs.has(ip) ? 'Public' : 'Non-public')
      }
    }
  }

  addAddresses(scope, [
    ...array(domainData?.ipv4),
    ...array(domainData?.ipv6),
    ...array(domainData?.public_addresses)
  ], domainData?.public_addresses)

  // Scope-apex data and original-target data must retain their own hostnames.
  const targetName = normalizeHostname(originalTarget?.hostname)
  const hasTarget = targetName && targetName !== scope && targetName.endsWith('.' + scope)
  const targetData = hasTarget ? originalTarget?.data : null
  if (hasTarget) {
    addAddresses(targetName, [
      ...array(targetData?.ipv4),
      ...array(targetData?.ipv6),
      ...array(targetData?.public_addresses)
    ], targetData?.public_addresses)
  }

  for (const item of Object.values(verification || {})) {
    if (item?.status !== 'Resolved') continue
    const hostname = normalizeHostname(item.domain)
    if (!hostname || hostname === scope) continue

    addAddresses(hostname, [
      ...array(item.ipv4),
      ...array(item.ipv6)
    ], item.public_addresses, Object.keys(item.errors || {}).length > 0)
  }

  // Do not extend an observed BGP prefix to other IPs. More-specific routes
  // may exist. Join providers and routing observations only by exact IP.
  const hostingByIP = new Map(
    [...array(targetData?.hosting?.ip_details), ...array(domainData?.hosting?.ip_details)]
      .map(item => [normalizeIP(item?.ip), item])
      .filter(([ip]) => ip)
  )

  const enrichmentByIP = new Map(
    Object.entries(hostingReports || {})
      .map(([ip, entry]) => [normalizeIP(ip), entry])
      .filter(([ip]) => ip)
  )

  const bgpByIP = new Map(
    Object.entries(bgpReports || {})
      .map(([ip, entry]) => [normalizeIP(ip), entry])
      .filter(([ip]) => ip)
  )

  return [...rows.values()].map(row => {
    const baseHosting = hostingByIP.get(row.ip)
    const hostingEntry = enrichmentByIP.get(row.ip)
    const newHosting = hostingEntry?.report &&
      normalizeIP(hostingEntry.report.ip) === row.ip ? hostingEntry.report : null
    const hosting = newHosting && !newHosting.error ? newHosting : baseHosting
    const entry = bgpByIP.get(row.ip)
    const report = entry?.report
    const matchingReport = report && normalizeIP(report.ip) === row.ip
      ? report
      : null

    const addressScope = row.scopes.size > 1
      ? 'Conflicting classification'
      : [...row.scopes][0] || 'Not classified'

    const observed = matchingReport?.status === 'observed' &&
      typeof matchingReport.prefix === 'string' &&
      array(matchingReport.origin_asns).length > 0

    const hostingStatus = addressScope === 'Non-public' ? 'Not applicable'
      : addressScope !== 'Public' ? 'Not checked'
      : hosting?.provider || hosting?.asn ? 'Observed'
      : hostingEntry?.error || newHosting?.error || baseHosting?.error ? 'Unavailable'
      : newHosting || baseHosting ? 'No data' : 'Not checked'

    return {
      ip: row.ip,
      hostnames: sorted([...row.hostnames]),
      partialHostnames: sorted([...row.partialHostnames]),
      addressScope,
      provider: addressScope === 'Public' ? hosting?.provider || null : null,
      ipinfoASN: addressScope === 'Public' ? hosting?.asn || null : null,
      hostingStatus,
      hostingError: hostingStatus === 'Unavailable'
        ? hostingEntry?.error || newHosting?.error || baseHosting?.error || 'IPinfo unavailable'
        : null,
      routingError: addressScope === 'Public' && !observed
        ? entry?.error || matchingReport?.error || null : null,
      bgpPrefix: addressScope === 'Public' && observed ? matchingReport.prefix : null,
      originAsns: addressScope === 'Public' && observed
        ? sorted(matchingReport.origin_asns)
        : [],
      routingStatus: addressScope !== 'Public'
        ? addressScope === 'Non-public'
          ? 'Not applicable'
          : 'Not checked'
        : observed
          ? 'Observed'
          : matchingReport?.status === 'not_observed'
            ? 'Not observed'
            : entry?.error || matchingReport?.status === 'unavailable'
              ? 'Unavailable'
              : 'Not checked'
    }
  })
}

export const GROUP_MODES = {
  ip: 'IP address',
  prefix: 'BGP prefix',
  asn: 'Origin ASN set',
  provider: 'Hosting provider'
}

export function groupInfrastructureRows(rows, mode = 'ip') {
  const groups = new Map()

  for (const row of rows) {
    const value = mode === 'prefix' ? row.bgpPrefix
      : mode === 'asn' ? row.originAsns.join(', ')
        : mode === 'provider' ? row.provider
          : row.ip

    // Keep unknown results separate: a shared "Not checked" label does
    // not show that two IPs belong to the same network.
    const label = value || (mode === 'provider' ? row.hostingStatus
      : mode === 'prefix' || mode === 'asn' ? row.routingStatus : null) || 'Not checked'
    const key = value ? `${mode}:${value}` : `${mode}:unknown:${row.ip}`

    if (!groups.has(key)) groups.set(key, { key, label, rows: [] })
    groups.get(key).rows.push(row)
  }

  return [...groups.values()].map(group => ({
    key: group.key,
    label: group.label,
    ips: sorted(group.rows.map(row => row.ip)),
    hostnames: sorted(group.rows.flatMap(row => row.hostnames)),
    partialHostnames: sorted(group.rows.flatMap(row => row.partialHostnames)),
    publicScopes: sorted(group.rows.map(row => row.addressScope)),
    prefixes: sorted(group.rows.map(row => row.bgpPrefix || row.routingStatus)),
    originAsns: sorted(group.rows.flatMap(row => row.originAsns.length
      ? row.originAsns : [row.routingStatus])),
    providers: sorted(group.rows.map(row => row.provider || (row.hostingStatus === 'Observed' ? 'No data' : row.hostingStatus))),
    ipinfoAsns: sorted(group.rows.map(row => row.ipinfoASN || (row.hostingStatus === 'Observed' ? 'No data' : row.hostingStatus))),
    routingStatuses: sorted(group.rows.map(row => row.routingStatus)),
    hostingErrors: sorted(group.rows.filter(row => row.hostingError)
      .map(row => `${row.ip}: ${row.hostingError}`)),
    routingErrors: sorted(group.rows.filter(row => row.routingError)
      .map(row => `${row.ip}: ${row.routingError}`))
  })).sort((a, b) => a.label.localeCompare(b.label, 'en', { numeric: true }))
}

export function filterInfrastructureGroups(groups, query) {
  const needle = String(query || '').trim().toLowerCase()
  if (!needle) return groups

  return groups.filter(group => [
    group.label,
    ...group.ips,
    ...group.hostnames,
    ...group.prefixes,
    ...group.originAsns,
    ...group.providers,
    ...group.ipinfoAsns,
    ...group.publicScopes,
    ...group.routingStatuses
  ].some(value => String(value).toLowerCase().includes(needle)))
}

// Work from already classified and deduplicated mapping rows, never guessed
// address ranges. Keep quota usage bounded; retry failures only on request.
export function selectEnrichmentBatch(rows, retry = false, limit = 10) {
  const eligible = new Map()
  const status = retry ? 'Unavailable' : 'Not checked'
  for (const row of rows) {
    if (row.addressScope !== 'Public') continue
    const ip = normalizeIP(row.ip)
    if (!ip) continue
    const routing = row.routingStatus === status
    const hosting = row.hostingStatus === status
    if (!routing && !hosting) continue
    const existing = eligible.get(ip)
    eligible.set(ip, {
      ip,
      routing: routing || Boolean(existing?.routing),
      hosting: hosting || Boolean(existing?.hosting)
    })
  }
  return [...eligible.values()].slice(0, Math.max(0, Math.min(10, limit)))
}
