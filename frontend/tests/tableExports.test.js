import test from 'node:test'
import assert from 'node:assert/strict'
import { buildBGPExport, buildExternalHostsExport, toCSV } from '../src/utils/resultExport.js'

test('selected BGP observation retains hostname associations and distinct ASNs', () => {
  const data = buildBGPExport('8.8.8.8', {
    status: 'observed', prefix: '8.8.8.0/24', prefix_length: 24,
    origin_asns: ['AS15169'], address_family: 4, address_count: 256
  }, ['example.com', 'www.example.com'], { asn: 'AS123', provider: 'Example' })
  assert.deepEqual(data.json.observation.associated_hostnames, ['example.com', 'www.example.com'])
  assert.deepEqual(data.json.observation.origin_asns, ['AS15169'])
  assert.equal(data.json.observation.ipinfo_asn, 'AS123')
  assert.equal(data.csv[1][3], '8.8.8.0/24')
})

test('no routing observation does not turn provider ASN into BGP origin', () => {
  const data = buildBGPExport('8.8.8.8', null, [], { asn: 'AS123' })
  assert.equal(data.json.observation.status, 'not_checked')
  assert.deepEqual(data.json.observation.origin_asns, [])
  assert.equal(data.csv.length, 1)
})

test('not-observed routing keeps its status and does not invent a prefix', () => {
  const data = buildBGPExport('8.8.8.8', { status: 'not_observed', prefix: 'stale', origin_asns: ['AS123'] })
  assert.equal(data.json.observation.prefix, null)
  assert.deepEqual(data.json.observation.origin_asns, [])
  assert.equal(data.csv[1][2], 'not_observed')
})

test('external hosts export includes every host beyond current page', () => {
  const hosts = Array.from({ length: 25 }, (_, i) => ({
    hostname: 'cdn' + i + '.example.com', references: i + 1, types: ['script', 'image']
  }))
  const data = buildExternalHostsExport({ hostname: 'example.com', external_hosts: hosts })
  assert.equal(data.json.hosts.length, 25)
  assert.equal(data.csv.length, 26)
  assert.equal(data.csv[1][2], 'script; image')
})

test('CSV export uses existing formula neutralization', () => {
  const data = buildExternalHostsExport({ external_hosts: [{ hostname: '=test', references: 1, types: ['image'] }] })
  assert.ok(toCSV(data.csv).includes('"\'=test"'))
})
