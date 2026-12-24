import test from 'node:test'
import assert from 'node:assert/strict'
import {
  normalizeIP,
  buildInfrastructureRows,
  groupInfrastructureRows,
  filterInfrastructureGroups,
  selectEnrichmentBatch
} from '../src/utils/infrastructureMapping.js'

const scope = 'example.com'
const root = {
  ipv4: ['192.0.2.1'],
  ipv6: ['2001:db8::1'],
  public_addresses: ['192.0.2.1', '2001:db8::1'],
  hosting: {
    ip_details: [{ ip: '192.0.2.1', provider: 'Example Networks', asn: 'AS64496' }]
  }
}

const verification = {
  www: {
    domain: 'www.example.com',
    status: 'Resolved',
    ipv4: ['192.0.2.1'],
    ipv6: ['2001:0db8:0:0:0:0:0:1'],
    public_addresses: ['192.0.2.1', '2001:db8::1'],
    errors: {}
  },
  mail: {
    domain: 'mail.example.com',
    status: 'Resolved',
    ipv4: ['192.0.2.2'],
    ipv6: [],
    public_addresses: ['192.0.2.2'],
    errors: {}
  },
  private: {
    domain: 'private.example.com',
    status: 'Resolved',
    ipv4: ['10.0.0.1'],
    ipv6: [],
    public_addresses: [],
    errors: {}
  },
  partial: {
    domain: 'partial.example.com',
    status: 'Resolved',
    ipv4: ['192.0.2.3'],
    ipv6: [],
    public_addresses: ['192.0.2.3'],
    errors: { AAAA: 'Timeout' }
  },
  missing: {
    domain: 'missing.example.com',
    status: 'NXDOMAIN',
    ipv4: [],
    ipv6: [],
    public_addresses: []
  }
}

const routing = {
  '192.0.2.1': {
    report: {
      ip: '192.0.2.1',
      status: 'observed',
      prefix: '192.0.2.0/24',
      origin_asns: ['AS64497', 'AS64496']
    }
  }
}

const rows = buildInfrastructureRows(scope, root, verification, routing)
const byIP = ip => rows.find(row => row.ip === ip)

test('normalizes canonical and expanded IPv6 addresses', () => {
  assert.equal(normalizeIP('2001:0db8:0:0:0:0:0:1'), '2001:db8::1')
  assert.equal(normalizeIP('192.0.2.1'), '192.0.2.1')
  assert.equal(normalizeIP('192.0.2.300'), '')
  assert.equal(normalizeIP('https://example.com'), '')
})

test('maps shared IPs without duplicating hostnames', () => {
  assert.equal(rows.length, 5)
  assert.deepEqual(byIP('192.0.2.1').hostnames, ['example.com', 'www.example.com'])
  assert.deepEqual(byIP('2001:db8::1').hostnames, ['example.com', 'www.example.com'])
})

test('does not extend a BGP result to another address in the prefix', () => {
  assert.equal(byIP('192.0.2.1').bgpPrefix, '192.0.2.0/24')
  assert.equal(byIP('192.0.2.2').bgpPrefix, null)
  assert.equal(byIP('192.0.2.2').routingStatus, 'Not checked')
})

test('preserves multi-origin routes and separates IPinfo ASN', () => {
  assert.deepEqual(byIP('192.0.2.1').originAsns, ['AS64496', 'AS64497'])
  assert.equal(byIP('192.0.2.1').ipinfoASN, 'AS64496')
})

test('retains non-public and partial DNS evidence', () => {
  assert.equal(byIP('10.0.0.1').addressScope, 'Non-public')
  assert.equal(byIP('10.0.0.1').routingStatus, 'Not applicable')
  assert.deepEqual(byIP('192.0.2.3').partialHostnames, ['partial.example.com'])
})

test('ignores unrelated hostnames and NXDOMAIN', () => {
  const result = buildInfrastructureRows(scope, root, {
    ...verification,
    foreign: { domain: 'example.com.other.test', status: 'Resolved', ipv4: ['9.9.9.9'] }
  }, routing)
  assert.equal(result.length, 5)
  assert(!result.some(row => row.hostnames.includes('missing.example.com')))
})

test('does not infer public status when legacy verification lacks classification', () => {
  const result = buildInfrastructureRows(scope, {}, {
    legacy: { domain: 'old.example.com', status: 'Resolved', ipv4: ['192.0.2.10'] }
  }, {})
  assert.equal(result[0].addressScope, 'Not classified')
})

test('keeps unknown groups separate', () => {
  const groups = groupInfrastructureRows(rows, 'prefix')
  assert.equal(groups.length, 5)
  assert.equal(groups.filter(group => group.label === 'Not checked').length, 3)
  assert.equal(groups.filter(group => group.label === 'Not applicable').length, 1)
})

test('groups only actual matching BGP observations', () => {
  const result = buildInfrastructureRows(scope, root, verification, {
    ...routing, '192.0.2.2': {
      report: { ip: '192.0.2.2', status: 'observed', prefix: '192.0.2.0/24',
        origin_asns: ['AS64496', 'AS64497'] }
    }
  })
  const groups = groupInfrastructureRows(result, 'prefix')
  const group = groups.find(item => item.label === '192.0.2.0/24')
  assert.deepEqual(group.ips, ['192.0.2.1', '192.0.2.2'])
  assert.deepEqual(group.hostnames, ['example.com', 'mail.example.com', 'www.example.com'])
  assert.equal(filterInfrastructureGroups(groups, 'mail.example.com').length, 1)
})

test('ignores stale associations after reverification', () => {
  const updated = {
    ...verification, mail: { domain: 'mail.example.com', status: 'NXDOMAIN', ipv4: [] }
  }
  const result = buildInfrastructureRows(scope, root, updated, routing)
  assert(!result.some(row => row.ip === '192.0.2.2'))
})

test('does not attach a mismatched BGP report to an IP', () => {
  const result = buildInfrastructureRows(scope, root, verification, {
    '192.0.2.1': { report: { ip: '192.0.2.2', status: 'observed',
      prefix: '192.0.2.0/24', origin_asns: ['AS64496'] } }
  })
  assert.equal(result.find(row => row.ip === '192.0.2.1').routingStatus, 'Not checked')
})

test('merges IPinfo enrichment only by exact public IP', () => {
  const result = buildInfrastructureRows(scope, root, verification, routing, {
    '192.0.2.2': { report: { ip: '192.0.2.2', provider: 'Mail Network', asn: 'AS64500' } },
    '192.0.2.3': { report: { ip: '192.0.2.99', provider: 'Wrong IP', asn: 'AS64501' } },
    '10.0.0.1': { report: { ip: '10.0.0.1', provider: 'Do not use', asn: 'AS64502' } }
  })
  const find = ip => result.find(row => row.ip === ip)
  assert.equal(find('192.0.2.1').provider, 'Example Networks')
  assert.equal(find('192.0.2.2').provider, 'Mail Network')
  assert.equal(find('192.0.2.2').ipinfoASN, 'AS64500')
  assert.equal(find('192.0.2.2').hostingStatus, 'Observed')
  assert.equal(find('192.0.2.3').provider, null)
  assert.equal(find('192.0.2.3').hostingStatus, 'Not checked')
  assert.equal(find('10.0.0.1').provider, null)
  assert.equal(find('10.0.0.1').hostingStatus, 'Not applicable')
  assert.equal(groupInfrastructureRows(result, 'provider').find(group =>
    group.label === 'Mail Network').ips[0], '192.0.2.2')
})

test('unavailable and no-data hosting results are distinct from unchecked', () => {
  const result = buildInfrastructureRows(scope, root, verification, routing, {
    '192.0.2.2': { report: { ip: '192.0.2.2', provider: null, asn: null, error: 'Rate limited' } },
    '192.0.2.3': { report: { ip: '192.0.2.3', provider: null, asn: null, error: null } }
  })
  assert.equal(result.find(row => row.ip === '192.0.2.2').hostingStatus, 'Unavailable')
  assert.equal(result.find(row => row.ip === '192.0.2.3').hostingStatus, 'No data')
  assert.equal(selectEnrichmentBatch(result).find(item => item.ip === '192.0.2.2').hosting, false)
  assert.equal(selectEnrichmentBatch(result, true).find(item => item.ip === '192.0.2.2').hosting, true)
})

test('batch checks only missing details of unique classified public IPs, up to 10', () => {
  const batch = selectEnrichmentBatch(rows)
  assert(!batch.some(item => item.ip === '10.0.0.1'))
  assert(!batch.some(item => item.ip === '192.0.2.1'))
  assert.deepEqual(batch.find(item => item.ip === '192.0.2.2'),
    { ip: '192.0.2.2', routing: true, hosting: true })
  const many = Array.from({ length: 25 }, (_, index) => ({
    ip: `192.0.2.${index + 1}`, addressScope: 'Public',
    routingStatus: 'Not checked', hostingStatus: 'Observed'
  }))
  assert.equal(selectEnrichmentBatch([...many, ...many], false, 50).length, 10)
  assert(selectEnrichmentBatch(many).every(item => item.routing && !item.hosting))
})
