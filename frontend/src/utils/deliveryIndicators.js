import { normalizeHostname } from './hostInventory.js'

// Match complete DNS labels, not arbitrary substrings or brand names.
// These suffixes identify service references, not confirmed active services.
// Rule references:
// https://developers.cloudflare.com/dns/zone-setups/partial-setup/setup/
// https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/CNAMEs.html
// https://learn.microsoft.com/en-us/azure/frontdoor/standard-premium/how-to-add-custom-domain
// https://techdocs.akamai.com/edge-hostnames/reference/api-concepts
// https://www.fastly.com/documentation/guides/getting-started/domains/securing-domains/tls-quick-start/
// Imperva association (heuristic): https://www.netify.ai/resources/domains/incapdns.net
const ALIAS_RULES = [
  ['Cloudflare', 'edge_alias', ['cdn.cloudflare.net']],
  ['Amazon CloudFront', 'edge_alias', ['cloudfront.net']],
  ['Azure Front Door', 'edge_alias', ['azurefd.net']],
  ['Akamai', 'edge_alias', ['edgekey.net', 'edgesuite.net', 'akamaized.net']],
  ['Fastly', 'edge_alias', ['global.fastly.net']],
  ['Imperva', 'waf_alias', ['incapdns.net']]
]

// Documented network affiliations. Never infer WAF or CDN configuration
// solely from an IPinfo name or an observed origin ASN.
const ASN_NETWORKS = {
  AS13335: ['Cloudflare', 'edge_network'],
  AS20940: ['Akamai', 'edge_network'],
  AS54113: ['Fastly', 'edge_network']
}
const PROVIDER_RULES = [
  [/^cloudflare(?: inc| ltd| limited)?$/, 'Cloudflare', 'edge_network'],
  [/^akamai(?: technologies)?(?: inc| ltd| limited)?$/, 'Akamai', 'edge_network'],
  [/^fastly(?: inc| ltd)?$/, 'Fastly', 'edge_network'],
  [/^(imperva|incapsula)(?: inc| ltd)?$/, 'Imperva', 'waf_network'],
  [/^amazon(?: com inc| web services(?: inc| llc)?| data services(?: [a-z]+){0,4})$/, 'Amazon', 'cloud_network'],
  [/^microsoft(?: corporation| corp)?$/, 'Microsoft', 'cloud_network'],
  [/^google(?: llc| inc| cloud)?$/, 'Google', 'cloud_network'],
  [/^digitalocean(?: llc| inc)?$/, 'DigitalOcean', 'cloud_network']
]

export const DELIVERY_LABELS = {
  edge_alias: 'CDN / edge reference',
  waf_alias: 'WAF service reference',
  edge_network: 'Edge provider network',
  waf_network: 'WAF provider network',
  cloud_network: 'Cloud provider network'
}

function distinct(items) {
  return [...new Map(items.map(item => [JSON.stringify(item), item])).values()]
}

function list(value) {
  return Array.isArray(value) ? value : []
}

function classifyAlias(value) {
  const name = normalizeHostname(value)
  if (!name || !name.split('.').every(label =>
    /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) return null
  for (const [provider, kind, suffixes] of ALIAS_RULES) {
    if (suffixes.some(suffix => name.endsWith('.' + suffix))) {
      return { provider, kind, value: name }
    }
  }
  return null
}

export function hostDeliveryIndicators(row) {
  const hostname = normalizeHostname(row?.hostname)
  if (!hostname) return []
  const evidence = []

  function add(target, source, status, recordType = '') {
    const match = classifyAlias(target)
    if (!match) return
    evidence.push({
      ...match, subject: hostname, scope: 'hostname', source, status, recordType
    })
  }

  // Existing address lookups expose aliases without new network requests.
  if (normalizeHostname(row.dns?.domain) === hostname) {
    for (const hop of list(row.dns.dns_aliases)) {
      if (hop?.record_type === 'A' || hop?.record_type === 'AAAA') {
        add(hop.target, 'DNS address response', row.dns.status, hop.record_type)
      }
    }
  }

  // Use agreed chains only. A missing target is still a reference,
  // not evidence that the CDN/WAF is currently serving this hostname.
  if (normalizeHostname(row.cname?.hostname) === hostname &&
      ['target_exists', 'potential_dangling'].includes(row.cname.status)) {
    for (const hop of list(row.cname.cname_chain)) {
      add(hop?.target, 'CNAME audit', row.cname.status)
    }
  }

  return distinct(evidence)
}

export function ipDeliveryIndicators(row) {
  if (row?.addressScope !== 'Public' || !row.ip) return []
  const evidence = []
  const providerName = typeof row.provider === 'string'
    ? row.provider.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim() : ''

  function add(provider, kind, source, value) {
    evidence.push({ provider, kind, scope: 'ip', subject: row.ip, source, value })
  }

  const rule = PROVIDER_RULES.find(([pattern]) => pattern.test(providerName))
  if (rule) add(rule[1], rule[2], 'IPinfo provider', row.provider)

  // Use IPinfo ASN separately from RIPEstat origin ASN. Never project one
  // IP's ASN onto the rest of a prefix or hostname list.
  if (Object.hasOwn(ASN_NETWORKS, row.ipinfoASN)) {
    const [provider, kind] = ASN_NETWORKS[row.ipinfoASN]
    add(provider, kind, 'IPinfo ASN', row.ipinfoASN)
  }
  for (const asn of list(row.originAsns)) {
    if (Object.hasOwn(ASN_NETWORKS, asn)) {
      const [provider, kind] = ASN_NETWORKS[asn]
      add(provider, kind, 'BGP origin ASN', asn)
    }
  }
  return distinct(evidence)
}

export function enrichDeliveryGroups(groups, rows, inventory) {
  const ipEvidence = new Map(rows.map(row => [row.ip, {
    indicators: ipDeliveryIndicators(row),
    checked: row.addressScope === 'Public' &&
      (row.routingStatus === 'Observed' || row.hostingStatus === 'Observed')
  }]))
  const hostEvidence = new Map(inventory.map(row => [row.hostname, {
    indicators: hostDeliveryIndicators(row),
    checked: (row.dns?.status === 'Resolved' && Array.isArray(row.dns.dns_aliases)) ||
      ['target_exists', 'no_cname', 'hostname_not_found', 'potential_dangling'].includes(row.cname?.status)
  }]))
  return groups.map(group => {
    const observations = [
      ...group.ips.map(ip => ipEvidence.get(ip)).filter(Boolean),
      ...group.hostnames.map(name => hostEvidence.get(name)).filter(Boolean)
    ]
    return {
      ...group,
      deliveryChecked: observations.some(item => item.checked || item.indicators.length),
      deliveryIndicators: distinct(observations.flatMap(item => item.indicators))
    }
  })
}

export function matchesDeliveryFilter(indicators, filter, checked = true) {
  if (filter === 'edge') return indicators.some(item => item.kind.startsWith('edge_'))
  if (filter === 'waf') return indicators.some(item => item.kind.startsWith('waf_'))
  if (filter === 'cloud') return indicators.some(item => item.kind === 'cloud_network')
  if (filter === 'none') return checked && indicators.length === 0
  if (filter === 'not_checked') return !checked
  return true
}

export function deliverySearchText(indicators) {
  return indicators.flatMap(item => [
    item.provider, DELIVERY_LABELS[item.kind], item.subject, item.source, item.value
  ])
}
