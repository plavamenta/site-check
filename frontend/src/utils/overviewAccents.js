// Match actual detail panel colors (independent from status/severity colors).
export const TAB_ACCENTS = {
  general: '#F2D479', discovery: '#66D9C7', network: '#84B8ED',
  reputation: '#F38C9B', 'server-side': '#B2A0E8',
  'client-side': '#E8AD82', 'threat-hunting': '#F4D2B9'
}

const PANEL_ACCENTS = {
  'domain-registration': '#66D9C7', 'domain-tls': '#F9D66D',
  'domain-ct': '#E8BB7D', 'domain-dns': '#91C995',
  'domain-history': '#84B8ED', 'domain-dns-security': '#F38C9B',
  'discovery-subdomains': '#66D9C7', 'discovery-reverse': '#84B8ED',
  'discovery-storage': '#F2D479',
  'network-details': '#84B8ED', 'network-bgp': '#66D9C7',
  'network-mapping': '#F2D479', 'network-privacy': '#C597D5',
  'client-results': '#E8AD82', 'client-scripts': '#66D9C7',
  'client-dependencies': '#66D9C7', 'client-hosts': '#84B8ED',
  'client-forms': '#F38C9B', 'client-iframes': '#C597D5',
  'client-websockets': '#F9D66D', 'client-tracking': '#E8AD82', 'client-redirects': '#E8AD82', 'script-inventory': '#66D9C7', 'local-network-references': '#F2D479', 'javascript-ast-analysis': '#84B8ED', 'obfuscation-analysis': '#C597D5', 'yara-detection': '#F38C9B', 'threat-findings': '#F4D2B9', 'ioc-extraction': '#91C995', 'ioc-reputation': '#90C6DA',
  headers: '#66D9C7', cookies: '#F2D479', redirects: '#84B8ED',
  policies: '#90C6DA', information: '#F38C9B', cors: '#C597D5',
  protocols: '#91C98D', documents: '#E8AD82', tls: '#81CFEB'
}
const METRIC_ACCENTS = {
  general: ['#66D9C7', '#F9D66D', '#91C995', '#F38C9B'],
  discovery: ['#66D9C7', '#84B8ED', '#91C995', '#F2D479'],
  network: ['#84B8ED', '#66D9C7', '#F2D479', '#C597D5'],
  'client-side': ['#66D9C7', '#84B8ED', '#F9D66D', '#F38C9B'],
  'threat-hunting': ['#F4D2B9', '#84B8ED', '#F2D479', '#66D9C7']
}
export function coverageAccent(tab, panel) {
  return PANEL_ACCENTS[panel] || TAB_ACCENTS[tab] || '#B2A0E8'
}
export function metricAccent(tab, index) {
  return METRIC_ACCENTS[tab]?.[index] || TAB_ACCENTS[tab] || '#B2A0E8'
}
