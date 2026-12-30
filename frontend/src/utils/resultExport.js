// CSV fields are quoted; dangerous spreadsheet formula prefixes are neutralized.
export function csvCell(value) {
  const text = value == null
    ? ''
    : typeof value === 'object'
      ? JSON.stringify(value)
      : String(value)

  const first = [...text].find(
    char => char.charCodeAt(0) > 31 && char.trim() !== ''
  )

  const dangerous = (
    first !== undefined && '=+-@'.includes(first)
  ) || ['\t', '\r', '\n'].some(
    prefix => text.startsWith(prefix)
  )

  const safe = dangerous ? "'" + text : text

  return '"' + safe.replace(/"/g, '""') + '"'
}

export function toCSV(rows) {
  return rows.map(row => row.map(csvCell).join(',')).join('\r\n') + '\r\n'
}

export function buildServerExport(domain, result, supplemental = {}, findings = [], coverage = []) {
  // Explicit export schema. No raw HTTP headers, cookie values, or credential material.
  const reports = {
    response: result ? {
      checked_at: result.checked_at, url: result.url, http_status: result.http_status,
      connected_ip: result.connected_ip, status: result.status, access_status: result.access_status,
      header_statuses: result.security_headers?.map(({ name, status }) => ({ name, status })) ?? null,
      cookie_attributes: result.cookie_security?.cookies?.map(c => ({
        name: c.name, domain: c.domain, secure: c.secure, http_only: c.http_only,
        same_site: c.same_site, status: c.status, host_only: c.host_only, expired: c.expired,
        prefix: c.prefix, prefix_status: c.prefix_status, prefix_requirements_missing: c.prefix_requirements_missing,
        partitioned: c.partitioned, expiry_source: c.expiry_source, duplicate_attributes: c.duplicate_attributes
      })) ?? null,
      redirects: result.https_redirects,
      technologies: result.response_insights?.information_disclosure?.technologies ?? [],
      csp_directives: result.security_headers?.find(h => h.name === 'Content-Security-Policy')?.policies?.map(group => ({
        mode: group.mode, policy_count: group.policy_count,
        policies: group.policies.map(policy => ({ directives: policy.directives.map(({ directive, effective_directive, state }) => ({ directive, effective_directive, state })) }))
      })) ?? null,
      response_policies: result.response_policies ? {
        cache_status: result.response_policies.cache_control.status,
        cross_origin: result.response_policies.cross_origin.map(({ header, policy, mode, status }) => ({ header, policy, mode, status })),
        isolation_candidate: result.response_policies.isolation_candidate
      } : null,
      hsts: result.response_insights?.hsts?.status,
      http_protocols: result.response_insights?.http_protocols?.protocols ?? []
    } : null,
    cors: supplemental.cors ? {
      target: supplemental.cors.target, status: supplemental.cors.status,
      findings: supplemental.cors.findings, checked_at: supplemental.cors.checked_at
    } : null,
    preflight: supplemental.preflight ? {
      target: supplemental.preflight.target, status: supplemental.preflight.status,
      checked_at: supplemental.preflight.checked_at,
      probes: supplemental.preflight.probes?.map(({ kind, http_status, status, decision, credentials_sample_allowed }) =>
        ({ kind, http_status, status, decision, credentials_sample_allowed }))
    } : null,
    preload: supplemental.preload ?? null,
    public_documents: supplemental.documents ?? null,
    tls: supplemental.tls ?? null
  }
  const json = { schema_version: 1, scope: 'server-side', domain, exported_at: new Date().toISOString(), findings, coverage, reports }
  const csv = [
    ['Section', 'Severity / status', 'Finding / observation', 'Evidence', 'Recommendation', 'Potential impact', 'Limitation'],
    ...findings.map(f => [f.panel, f.severity, f.title, f.evidence, f.recommendation, f.potentialImpact, f.limitation]),
    ...coverage.map(c => ['coverage', c.status, c.name, '', '']),
    ...(reports.response?.header_statuses || []).map(h => ['headers', h.status, h.name, '', '']),
    ...(reports.response?.csp_directives || []).flatMap(group => group.policies.flatMap((policy, index) =>
      policy.directives.map(d => ['CSP ' + group.mode, d.state, 'Policy ' + (index + 1) + ' · ' + d.directive, d.effective_directive, '']))),
    ...(reports.response?.response_policies ? [['policies', reports.response.response_policies.cache_status, 'Cache-Control', '', '']] : []),
    ...(reports.response?.response_policies?.cross_origin || []).map(p => ['policies', p.status, p.header, p.policy, '']),
    ...(reports.preflight?.probes || []).map(p => ['CORS preflight', p.status, p.kind, p.decision + ' · HTTP ' + (p.http_status ?? '—'), '']),
    ...(reports.response?.cookie_attributes || []).map(c => ['cookies', c.status, c.name, c, '']),
    ...(reports.response?.technologies || []).map(t => ['information', 'Observed', t.product, t.version || 'Version not disclosed', '']),
    ...(reports.response?.redirects?.http?.chain || []).map(h => ['http redirect chain', h.status, h.url, h.redirect_to, '']),
    ...(reports.response?.redirects?.https?.chain || []).map(h => ['https redirect chain', h.status, h.url, h.redirect_to, '']),
    ...(reports.tls?.versions || []).map(v => ['tls', v.status, v.version, [reports.tls.connected_ip, v.cipher, v.reason].filter(Boolean).join(' · '), '']),
    ...(reports.tls?.cipher_samples || []).map(v => ['tls cipher sample', v.status, v.offered_cipher, v.cipher || v.reason, '']),
    ...(reports.public_documents?.documents || []).map(d => ['documents', d.status, d.document, d.details || d.reason, ''])
  ]
  return { json, csv: csv.map(row => [...row, ...Array(Math.max(0, 7 - row.length)).fill('')]) }
}

export function buildHostExport(domain, inventory) {
  const hosts = inventory.map(h => ({
    hostname: h.hostname, source: h.source, providers: h.providers || [], labels: h.labels,
    dns: h.dns, cname: h.cname, cname_error: h.cnameError, delivery_indicators: h.deliveryIndicators || []
  }))
  return {
    json: { schema_version: 1, scope: 'host-inventory', domain, exported_at: new Date().toISOString(), hosts },
    csv: [
      ['Hostname', 'Source', 'Labels', 'DNS status', 'IPv4', 'IPv6', 'Public addresses', 'CNAME status', 'CNAME targets', 'DNS verified at', 'Delivery indicators', 'Storage references', 'Discovery providers'],
      ...hosts.map(h => [
        h.hostname, h.source, h.labels.join('; '), h.dns?.status || 'Not checked',
        h.dns?.ipv4?.join('; '), h.dns?.ipv6?.join('; '), h.dns?.public_addresses?.join('; '),
        h.cname?.status || 'Not checked', h.cname?.cname_chain?.map(hop => hop.target).join('; '), h.dns?.verified_at, h.delivery_indicators, h.dns?.storage_references, h.providers.join('; ')
      ])
    ]
  }
}

export function buildNetworkExport(domain, rows) {
  return {
    json: { schema_version: 1, scope: 'network-mapping', domain, exported_at: new Date().toISOString(), rows },
    csv: [
      ['IP', 'Hostnames', 'Address scope', 'BGP prefix', 'Origin ASN(s)', 'IPinfo provider', 'IPinfo ASN', 'Routing status', 'Hosting status', 'Partial DNS hostnames', 'Delivery indicators'],
      ...rows.map(row => [
        row.ip, row.hostnames.join('; '), row.addressScope, row.bgpPrefix,
        row.originAsns.join('; '), row.provider, row.ipinfoASN, row.routingStatus,
        row.hostingStatus, row.partialHostnames.join('; '), row.deliveryIndicators || []
      ])
    ]
  }
}

// Export only the selected IP's current routing observation, keeping
// routing origin separate from provider-reported ASN.
export function buildBGPExport(ip, report, hostnames = [], hosting = null) {
  const observed = report?.status === 'observed'
  const row = {
    ip,
    associated_hostnames: [...hostnames],
    status: report?.status ?? 'not_checked',
    prefix: observed ? report.prefix ?? null : null,
    address_family: report?.address_family ?? null,
    prefix_length: observed ? report.prefix_length ?? null : null,
    address_count: observed ? report.address_count ?? null : null,
    origin_asns: observed ? (report.origin_asns ?? []) : [],
    ipinfo_asn: hosting?.asn ?? null,
    ipinfo_provider: hosting?.provider ?? null,
    checked_at: report?.checked_at ?? null,
    error: report?.error ?? null
  }
  return {
    json: { schema_version: 1, scope: 'asn-network-prefix', exported_at: new Date().toISOString(), observation: row },
    csv: [
      ['IP address', 'Associated hostnames', 'Routing status', 'BGP prefix', 'Address family', 'Prefix length', 'Addresses in prefix', 'Origin ASNs', 'IPinfo ASN', 'IPinfo provider', 'Checked at', 'Error'],
      ...(report ? [[
        row.ip, row.associated_hostnames.join('; '), row.status, row.prefix,
        row.address_family, row.prefix_length, row.address_count, row.origin_asns.join('; '),
        row.ipinfo_asn, row.ipinfo_provider, row.checked_at, row.error
      ]] : [])
    ]
  }
}

// Include every observed host, not just the visible pagination page.
export function buildExternalHostsExport(report) {
  const hosts = (report?.external_hosts ?? []).map(item => ({
    hostname: item.hostname,
    references: item.references,
    types: Array.isArray(item.types) ? [...item.types] : []
  }))
  return {
    json: {
      schema_version: 1, scope: 'external-hosts',
      hostname: report?.hostname ?? null, page_url: report?.page_url ?? null,
      checked_at: report?.checked_at ?? null, status: report?.status ?? null,
      truncated: report?.truncated ?? null, exported_at: new Date().toISOString(),
      hosts
    },
    csv: [
      ['Hostname', 'References', 'Resource types'],
      ...hosts.map(item => [item.hostname, item.references, item.types.join('; ')])
    ]
  }
}
