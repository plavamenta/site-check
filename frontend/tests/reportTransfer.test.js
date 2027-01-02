import test from 'node:test'
import assert from 'node:assert/strict'
import { createReportTransfer, transferredResponse, transferredDiscoveryPage, targetRequest } from '../src/utils/reportTransfer.js'
import { ALL_REPORT_ITEMS, reportContext, runReport } from '../src/utils/reportPlan.js'

const ctx = reportContext('example.com', 'example.com', 'https://example.com/login')
const api = { status: 'ok', checked_at: '2026-12-28T12:00:00Z', warnings: [], cached: false, source: 'fixture', target: 'example.com', error: null }
const observation = (url, raw, method = 'GET', body) => ({ url, method, body, raw: { api, ...raw } })

test('transfer preserves original native responses independently of reduced report rows and exact URL options', () => {
  const headers = { requested_path: '/login', requested_scheme: 'https', security_headers: [{name:'CSP', value:'sample'}] }
  const transfer = createReportTransfer(ctx, [
    observation('/api/server-side/headers/example.com?scheme=https&path=%2Flogin', headers),
    observation('/api/threat-hunting/scripts/example.com?path=%2Flogin&scheme=https&include_third_party=false', {scripts:[], ioc_reputation:{snapshot_id:'private'}}),
    observation('/api/dns-records/example.com', {records:[]}),
    observation('/api/domain/example.com', {registration:{registrar:'Test'}}),
  ], {results:[]})
  const same = targetRequest('/api/server-side/headers/', 'example.com', 'https://example.com/login')
  assert.deepEqual(transferredResponse(transfer, same).security_headers, headers.security_headers)
  assert.equal(transferredResponse(transfer, targetRequest('/api/server-side/headers/', 'example.com','http://example.com/login')), null)
  assert.equal(transferredResponse(transfer, targetRequest('/api/server-side/headers/', 'example.com','https://example.com/')), null)
  assert.equal(targetRequest('/api/server-side/headers/', 'example.com','https://other.example/login'), null)
  const script = targetRequest('/api/threat-hunting/scripts/', 'example.com', 'https://example.com/login', {include_third_party:'false'})
  assert.equal(transferredResponse(transfer, script).ioc_reputation, undefined)
  assert.equal(transferredResponse(transfer, script + '&include_third_party=true'), null)
  assert.deepEqual(transferredResponse(transfer, '/api/dns-records/example.com?resolver=cloudflare').records, [])
  assert.equal(transferredResponse(transfer, '/api/dns-records/example.com?resolver=google'), null)
  assert.equal(transferredResponse(transfer, '/api/domain/other.example'), null)
})

test('completed DNS observations merge only requested, in-scope hostnames and keep provider metadata', () => {
  const dns = domain => ({domain, status:'Resolved', ipv4:['203.0.113.4'], ipv6:[], public_addresses:['203.0.113.4']})
  const row = observation('/api/subdomains/example.com/verify', {results:[dns('www.example.com'),dns('else.example.com'),dns('unrelated.test')]}, 'POST', JSON.stringify({hostnames:['www.example.com','unrelated.test']}))
  const transfer = createReportTransfer(ctx, [row], {})
  assert.deepEqual(Object.keys(transfer.inventory.verification), ['www.example.com'])
  assert.equal(transfer.inventory.verification['www.example.com'].status, 'Resolved')
  row.raw.results[0].ipv4.push('203.0.113.5')
  assert.deepEqual(transfer.inventory.verification['www.example.com'].ipv4, ['203.0.113.4'])
})

test('imported Subfinder prefix provides only complete pages of original non-dynamic matching results', () => {
  const subdomains = Array.from({length: 50}, (_, i) => 'host'+i+'.example.com')
  const raw = { domain:'example.com', snapshot_id:'a'.repeat(32), total_matching:100, subdomains, details:{},api }
  const transfer = createReportTransfer(ctx, [], {},raw)
  assert.equal(transferredDiscoveryPage(transfer.discovery,1).subdomains.length,15)
  assert.equal(transferredDiscoveryPage(transfer.discovery,1).total_pages,7)
  assert.equal(transferredDiscoveryPage(transfer.discovery,4),null)
  assert.equal(transferredDiscoveryPage({...raw,total_matching:50},4).subdomains.length,5)
  assert.equal(createReportTransfer({...ctx,scope:'other.example'},[],{},raw).discovery,null)
})

test('report run publishes original shared GET once even for multiple report sections without embedding raw evidence in export', async () => {
  let calls = 0
  let transfer
  const items = ALL_REPORT_ITEMS.filter(i => ['general:registration','general:tls'].includes(i.key))
  const original = { registration:{registrar:'Example', raw_private:'not in exported row'}, endpoints:[], api }
  const report = await runReport(items,ctx, { recent:()=>null, request:async()=>{calls++;return original}, onTransfer:value=>{transfer=value} })
  assert.equal(calls,1)
  assert.equal(report.results.length,2)
  assert.equal(transferredResponse(transfer,'/api/domain/example.com').registration.raw_private,'not in exported row')
  assert.equal(JSON.stringify(report).includes('raw_private'),false)
  assert.equal(transfer.report,report)
})
