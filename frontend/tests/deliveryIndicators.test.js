import test from 'node:test'
import assert from 'node:assert/strict'
import {
  hostDeliveryIndicators, ipDeliveryIndicators, enrichDeliveryGroups, matchesDeliveryFilter
} from '../src/utils/deliveryIndicators.js'

const hostname = 'www.example.com'
const host = (target, type = 'A') => ({
  hostname,
  dns: { domain: hostname, status: 'Resolved', dns_aliases: [
    { hostname, target, record_type: type }
  ] }
})

test('recognizes documented CDN aliases with exact DNS boundaries', () => {
  for (const [target, provider] of [
    ['D123.CLOUDFRONT.NET.', 'Amazon CloudFront'],
    ['app.azurefd.net', 'Azure Front Door'],
    ['app.cdn.cloudflare.net', 'Cloudflare'],
    ['a.example.edgekey.net', 'Akamai'],
    ['dualstack.j.sni.global.fastly.net', 'Fastly']
  ]) {
    const [result] = hostDeliveryIndicators(host(target))
    assert.equal(result.provider, provider)
    assert.equal(result.kind, 'edge_alias')
    assert.equal(result.scope, 'hostname')
    assert.equal(result.subject, hostname)
  }
  for (const target of ['badcloudfront.net', 'fake.cloudfront.net.example.org',
    'cloudfront.net', 'notcdn.cloudflare.net', 'https://app.azurefd.net/']) {
    assert.deepEqual(hostDeliveryIndicators(host(target)), [])
  }
})

test('WAF alias is a reference rather than a confirmed WAF', () => {
  const [result] = hostDeliveryIndicators(host('example.x.incapdns.net'))
  assert.equal(result.kind, 'waf_alias')
  assert.equal(result.provider, 'Imperva')
  assert(matchesDeliveryFilter([result], 'waf'))
  assert(!matchesDeliveryFilter([result], 'edge'))
})

test('separate CNAME findings keep missing-target status and ignore inconclusive chains', () => {
  const row = { hostname, cname: { hostname, status: 'potential_dangling',
    cname_chain: [{ hostname, target: 'app.cloudfront.net' }] } }
  assert.equal(hostDeliveryIndicators(row)[0].status, 'potential_dangling')
  assert.deepEqual(hostDeliveryIndicators({
    ...row, cname: { ...row.cname, status: 'inconclusive' }
  }), [])
  assert.deepEqual(hostDeliveryIndicators({
    ...row, cname: { ...row.cname, hostname: 'foreign.example.org' }
  }), [])
})

test('known IPinfo and BGP affiliations remain network-level observations', () => {
  const indicators = ipDeliveryIndicators({
    ip: '192.0.2.1', addressScope: 'Public', provider: 'Cloudflare, Inc.',
    ipinfoASN: 'AS13335', originAsns: ['AS13335', 'AS64500']
  })
  assert.equal(indicators.length, 3)
  assert(indicators.every(item => item.scope === 'ip' && item.kind === 'edge_network'))
  assert(!matchesDeliveryFilter(indicators, 'waf'))
})

test('generic cloud networks never become CDN or WAF evidence', () => {
  const indicators = ipDeliveryIndicators({
    ip: '192.0.2.1', addressScope: 'Public', provider: 'Amazon.com, Inc.'
  })
  assert.equal(indicators[0].kind, 'cloud_network')
  assert(!matchesDeliveryFilter(indicators, 'edge'))
  assert(!matchesDeliveryFilter(indicators, 'waf'))
  assert.deepEqual(ipDeliveryIndicators({
    ip: '10.0.0.1', addressScope: 'Non-public', provider: 'Cloudflare, Inc.',
    originAsns: ['AS13335']
  }), [])
  assert.deepEqual(ipDeliveryIndicators({
    ip: '192.0.2.2', addressScope: 'Public', provider: 'Not Cloudflare'
  }), [])
})

test('group evidence cannot spread to unrelated IPs or hostnames', () => {
  const rows = [
    { ip: '192.0.2.1', addressScope: 'Public', originAsns: ['AS54113'], routingStatus: 'Observed' },
    { ip: '192.0.2.2', addressScope: 'Public', provider: 'Example Network', hostingStatus: 'Observed' },
    { ip: '192.0.2.3', addressScope: 'Public' }
  ]
  const groups = rows.map((row, index) => ({
    ips: [row.ip], hostnames: index === 0 ? [hostname, 'shared.example.com'] : ['other.example.com']
  }))
  const results = enrichDeliveryGroups(groups, rows, [host('app.cloudfront.net')])
  assert.equal(results[0].deliveryIndicators.length, 2)
  assert(results[0].deliveryIndicators.some(item => item.scope === 'hostname' && item.subject === hostname))
  assert(!results[0].deliveryIndicators.some(item => item.subject === 'shared.example.com'))
  assert.equal(results[1].deliveryIndicators.length, 0)
  assert.equal(results[1].deliveryChecked, true)
  assert.equal(results[2].deliveryChecked, false)
  assert(matchesDeliveryFilter(results[1].deliveryIndicators, 'none', results[1].deliveryChecked))
  assert(matchesDeliveryFilter(results[2].deliveryIndicators, 'not_checked', results[2].deliveryChecked))
})
