// Helpers for choosing report sections: search, dependencies, shared requests.
import { ALL_REPORT_ITEMS } from './reportDefinitions.js'

const SEARCH_TERMS = {
  'general:registration': 'whois rdap registrar expiry', 'general:tls': 'ssl certificate https', 'general:ct': 'crt.sh ssl certificates logs',
  'general:dns': 'a aaaa mx txt ns cname', 'general:dns-security': 'spf dmarc dkim dnssec caa email', 'general:history': 'passive dns',
  'discovery:addresses': 'ipv4 ipv6', 'discovery:subfinder': 'subdomains hosts', 'discovery:cname': 'takeover dangling',
  'discovery:storage-dns': 's3 bucket azure', 'discovery:storage-content': 's3 bucket azure', 'network:base': 'ip hosting',
  'network:bgp': 'asn prefix', 'network:hosting': 'asn provider', 'network:privacy': 'vpn proxy tor',
  'server-side:headers': 'csp hsts cookie cookies', 'server-side:cors': 'origin', 'server-side:documents': 'security.txt robots sitemap',
  'server-side:tls': 'ssl versions ciphers', 'server-side:preload': 'hsts https', 'client-side:html': 'javascript sri',
  'client-side:dependencies': 'javascript libraries', 'client-side:tracking': 'analytics', 'threat-hunting:yara': 'malware rules',
  'threat-hunting:ioc-extraction': 'indicators', 'threat-hunting:static-analysis': 'javascript ast'
}

export function matchesSearch(item, groupLabel, query) {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean)
  const text = [item.label, groupLabel, item.id, SEARCH_TERMS[item.key], item.external ? 'reputation provider' : ''].join(' ').toLowerCase()
  return words.every(word => text.includes(word))
}

const IP_ROWS = ALL_REPORT_ITEMS.filter(item => item.ipPrefix).map(item => item.key)
// What has to run before a section can produce its result.
export const REQUIRES = {
  'discovery:verification': ['discovery:subfinder'],
  'discovery:cname': ['discovery:subfinder'],
  'network:mapping': ['discovery:addresses'],
  ...Object.fromEntries(IP_ROWS.map(key => [key, ['discovery:addresses']]))
}
const label = key => ALL_REPORT_ITEMS.find(item => item.key === key).label

export function dependencyNotes(item, selected, context = null) {
  // Discovery sections describe the scope; some IP checks look up the target host instead.
  const otherHost = item.targetIP && context && context.domain !== context.scope
  const notes = otherHost ? ['Requires an address lookup of ' + context.domain + ' – runs automatically.']
    : (REQUIRES[item.key] || []).map(key => 'Requires ' + label(key) + (selected.includes(key)
      ? ' (selected).' : ' – runs automatically; its own result is not added to the report.'))
  if (item.key === 'network:mapping') notes.push(selected.includes('discovery:verification')
    ? 'Includes the new DNS verification results.' : 'Select DNS verification to recheck hostnames; otherwise only earlier observations are mapped.')
  if (item.operation === 'manual') notes.push('Requires a manual IOC lookup in Script Threat Hunting; nothing is looked up automatically.')
  const needed = Object.entries(REQUIRES).filter(([, keys]) => keys.includes(item.key)).map(([key]) => label(key))
  if (needed.length) notes.push('Needed by ' + needed.join(', ') + '.')
  return notes
}

// Sections that are filled from one and the same backend request.
export function sharedRequests(context) {
  const byURL = new Map()
  for (const item of ALL_REPORT_ITEMS) {
    if (!item.url || item.operation === 'subdomains') continue
    const url = item.url(context)
    byURL.set(url, [...(byURL.get(url) || []), item])
  }
  return [...byURL.values()].filter(items => items.length > 1)
}
