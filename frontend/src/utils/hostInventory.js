export const CNAME_STATUSES = {
  potential_dangling: ['Potential dangling CNAME', 'dns-unknown'],
  target_exists: ['CNAME target exists', 'dns-resolved'],
  no_cname: ['No CNAME observed', 'dns-unverified'],
  hostname_not_found: ['Hostname not found', 'dns-unverified'],
  inconclusive: ['Inconclusive', 'dns-unknown']
}

const LABELS = {
  dev: 'Development', development: 'Development',
  stage: 'Staging', staging: 'Staging',
  admin: 'Admin', vpn: 'VPN',
  mail: 'Mail', smtp: 'Mail', imap: 'Mail', pop: 'Mail', pop3: 'Mail', mx: 'Mail', webmail: 'Mail', autodiscover: 'Mail',
  api: 'API',
  test: 'Testing', testing: 'Testing', qa: 'Testing', uat: 'Testing',
  internal: 'Internal'
}

export function normalizeHostname(value) {
  return typeof value === 'string'
    ? value.trim().toLowerCase().replace(/\.$/, '')
    : ''
}

export function inScope(hostname, domain) {
  const name = normalizeHostname(hostname)
  const scope = normalizeHostname(domain)
  return Boolean(scope && name && name.length <= 253 &&
    name.split('.').every(label =>
      /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)
    ) && (name === scope || name.endsWith('.' + scope)))
}

export function getHostnameLabels(hostname, domain) {
  const name = normalizeHostname(hostname)
  const scope = normalizeHostname(domain)
  if (!inScope(name, scope) || name === scope) return []
  const tokens = name.slice(0, -(scope.length + 1)).split(/[.-]+/).map(token => token.replace(/\d+$/, ''))
  return [...new Set(tokens.filter(token => Object.hasOwn(LABELS, token))
    .map(token => LABELS[token]))]
}

export function isDynamicHostname(hostname, domain) {
  const name = normalizeHostname(hostname)
  const scope = normalizeHostname(domain)
  return name !== scope && inScope(name, scope) &&
    name.slice(0, -(scope.length + 1)).split('.').includes('dynamic')
}

export function buildHostInventory(domain, discovered = [], manual = [],
  verification = {}, cnameReports = {}, providerDetails = {}) {
  const scope = normalizeHostname(domain)
  const names = new Map()

  for (const value of Array.isArray(discovered) ? discovered : []) {
    const hostname = normalizeHostname(value)
    if (hostname !== scope && inScope(hostname, scope)) names.set(hostname, 'Subfinder')
  }

  for (const value of manual) {
    const hostname = normalizeHostname(value)
    if (hostname !== scope && inScope(hostname, scope) && !names.has(hostname)) names.set(hostname, 'Manual')
  }

  return [...names].map(([hostname, source]) => {
    const candidate = Object.hasOwn(verification, hostname) ? verification[hostname] : null
    const dns = normalizeHostname(candidate?.domain) === hostname ? candidate : null
    const entry = Object.hasOwn(cnameReports, hostname) ? cnameReports[hostname] : null
    const report = entry?.report
    const cname = report?.hostname === hostname && report?.domain === scope &&
      Object.hasOwn(CNAME_STATUSES, report.status) ? report : null

    return {
      hostname, source, dns, cname, cnameError: entry?.error || null,
      providers: Object.hasOwn(providerDetails, hostname) && Array.isArray(providerDetails[hostname])
        ? providerDetails[hostname] : [],
      dynamic: isDynamicHostname(hostname, scope),
      labels: getHostnameLabels(hostname, scope)
    }
  })
}

// Passive pages are not an inventory of all collected DNS/CNAME evidence.
export function buildCollectedHostInventory(domain, manual = [], verification = {},
  cnameReports = {}, providerDetails = {}) {
  const manualSet = new Set(manual.map(normalizeHostname))
  const names = [...new Set([...Object.keys(verification), ...Object.keys(cnameReports)])]
    .filter(name => !manualSet.has(normalizeHostname(name)) || Object.hasOwn(providerDetails, name))
  return buildHostInventory(domain, names, manual, verification, cnameReports, providerDetails)
}

export function filterHosts(rows, query = '', filter = 'all') {
  const needle = query.trim().toLowerCase()
  return rows.filter(row => {
    if (filter === 'interesting' && !row.labels.length) return false
    if (filter === 'dangling' && row.cname?.status !== 'potential_dangling') return false
    if (filter === 'resolved' && row.dns?.status !== 'Resolved') return false
    if (filter === 'unchecked' && row.dns && row.cname) return false
    return !needle || [
      row.hostname, ...row.labels, ...(row.providers || []), row.dns?.status, row.cname?.status,
      ...(row.dns?.ipv4 || []), ...(row.dns?.ipv6 || []),
      row.cname && CNAME_STATUSES[row.cname.status][0]
    ].some(value => typeof value === 'string' && value.toLowerCase().includes(needle))
  })
}

// Add hostname evidence to existing IP/ASN/provider groups; do not infer
// an address, provider or route from a CNAME target or a name label.
export function enrichInfrastructureGroups(groups, inventory) {
  const byHostname = new Map(inventory.map(item => [item.hostname, item]))
  return groups.map(group => {
    const hosts = group.hostnames.map(name => byHostname.get(name)).filter(Boolean)
    return {
      ...group,
      labels: [...new Set(hosts.flatMap(host => host.labels))],
      cnameStatuses: [...new Set(hosts.filter(host => host.cname)
        .map(host => CNAME_STATUSES[host.cname.status][0]))]
    }
  })
}
