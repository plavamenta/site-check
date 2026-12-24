import { normalizeIP } from './infrastructureMapping.js'

export function currentDNSMatch(ip, data, hostname) {
  const normalized = normalizeIP(ip)
  if (!normalized || data?.domain !== hostname) return 'unknown'
  const addresses = [...(data.ipv4 || []), ...(data.ipv6 || [])]
  if (addresses.some(address => normalizeIP(address) === normalized)) return 'match'
  const family = normalized.includes(':') ? 'ipv6' : 'ipv4'
  return ['ok', 'no_data'].includes(data.dns_address_status?.[family])
    ? 'not_observed' : 'unknown'
}

export function filterHistory(rows, query, fields) {
  const needle = query.trim().toLowerCase()
  if (!needle) return rows
  return rows.filter(row => fields(row).flat(Infinity).some(value =>
    typeof value === 'string' && value.toLowerCase().includes(needle)))
}
