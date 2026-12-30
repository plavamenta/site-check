import test from 'node:test'
import assert from 'node:assert/strict'
import { safeEvidence } from '../src/utils/reportDefinitions.js'
import { scriptSnapshot, cleanScriptSnapshots, previousScriptSnapshot, compareScripts } from '../src/utils/scriptMonitoring.js'
import { collectedClientPage, collectedServerPage, correlateCSP } from '../src/utils/cspCorrelation.js'

const page = 'https://example.com/'
const hex = char => char.repeat(64)
const row = (id, sha, status = 'collected') => ({ reference_id: hex(id), url: page + id + '.js', sha256: sha ? hex(sha) : null, status })
const data = (day, scripts, complete = true, thirdParty = false) => ({
  target_url: page, page_id: hex('a'), checked_at: '2026-12-' + day + 'T12:00:00Z',
  include_third_party: thirdParty, inventory_complete: complete, summary: {}, scripts, status: 'ok'
})

test('monitoring distinguishes modified, unchanged, new, removed and unverified from complete bytes', () => {
  const old = scriptSnapshot(data('01', [row('a','a'), row('b','b'), row('c','c'), row('d','d')]))
  const next = scriptSnapshot(data('02', [row('a','b'), row('b','b'), row('d',null,'blocked'), row('e','e')]))
  const changes = compareScripts(old, next)
  assert.deepEqual(Object.fromEntries(changes.map(r => [r.id[0], r.status])), { a:'Modified', b:'Unchanged', c:'Removed', d:'Unverified', e:'New' })
  assert.equal(compareScripts(old, scriptSnapshot(data('03', [row('a','a')], false))).find(r => r.id === hex('b')).status, 'Current reference unknown')
  assert.equal(compareScripts({ ...old, complete:false }, next).find(r => r.id === hex('e')).status, 'Prior reference unknown')
  assert.equal(compareScripts(old, scriptSnapshot(data('02', [row('a','b')], true, true))), null)
})

test('saved monitoring snapshots are bounded, safe, deduplicated and cannot treat cached observations as new', () => {
  const report = data('01', [row('b','a'), row('b','a'), { ...row('c','b'), url: page + 'secret?token=x' }])
  const snapshot = scriptSnapshot(report)
  assert.equal(snapshot.scripts.length, 1)
  const history = cleanScriptSnapshots({ snapshots:[snapshot, snapshot] })
  assert.equal(history.snapshots.length, 1)
  assert.equal(previousScriptSnapshot(snapshot, history.snapshots), null)
  const next = scriptSnapshot(data('02', [row('b','b')]))
  assert.equal(previousScriptSnapshot(next, history.snapshots).at, snapshot.at)
})

test('client-side CSP uses matched server header evidence even after a resource analysis', () => {
  const client = { tab:'client-side', base_key:'client-side:html', target:page, observation:1, provider_status:'ok',
    data:{ page_url:page, http_status:200, scripts:[{ kind:'external', url:'https://cdn.example.net/a.js' }] } }
  const result = { base_key:'server-side:headers', tab:'server-side', target:page, observation:2, provider_status:'ok',
    data:{ url:page, http_status:200, security_headers:[{ name:'Content-Security-Policy', policies:[{ mode:'enforce', header_present:true, policies:[{ directives:[{ directive:'script-src-elem', state:'source_list', sources:['https://cdn.example.net/'] }] }] }] }] } }
  const snapshot = { results:[client, { ...result, data: safeEvidence(result.data) }, { ...client, base_key:'client-side:resource-intelligence', observation:3 }] }
  const html = collectedClientPage(snapshot, page, page)
  const server = collectedServerPage(snapshot, page, page)
  assert.equal(correlateCSP(server, html)[0].enforced, 'Source match')
  assert.equal(collectedServerPage(snapshot, page, page + 'other'), null)
})

test('CSP absent or malformed source strings are indeterminate, never a render crash', () => {
  const client = { page_url: page, http_status: 200, scripts: [{ kind: 'external', url: page + 'a.js' }] }
  const server = { url: page, http_status: 200, status: 'ok', security_headers: [{ name: 'Content-Security-Policy',
    policies: [{ mode: 'enforce', header_present: true, policies: [{ directives: [
      { directive: 'script-src-elem', state: 'source_list', sources: [undefined, null] }
    ] }] }] }] }
  assert.equal(correlateCSP(server, client)[0].enforced, 'Indeterminate')
})
