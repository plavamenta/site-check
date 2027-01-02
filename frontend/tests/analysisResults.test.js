import test from 'node:test'
import assert from 'node:assert/strict'
import { apiRequest } from '../src/api/client.js'
import { getDiscovery } from '../src/api/discovery.js'
import {
  beginAnalysisRequest, collectedRevision, collectedSnapshot, recentReportRequest,
  setAnalysisInvestigation, subscribeCollected
} from '../src/utils/analysisResults.js'
import { requestKey } from '../src/utils/analysisRequestIdentity.js'
import { createReportTransfer, reportSnapshot, transferredResponse } from '../src/utils/reportTransfer.js'
import { changedTransferObservations } from '../src/utils/transferObservations.js'
import { siteWarning } from '../src/utils/siteAvailability.js'

const host = 'example.com'
const path = '/api/server-side/headers/' + host
const metadata = () => ({
  status: 'ok', target: host, source: 'fixture', checked_at: new Date().toISOString(),
  cached: false, warnings: [], error: null
})
const raw = data => ({ ...data, api: metadata() })
const json = data => new Response(JSON.stringify({ ...metadata(), data }), {
  headers: { 'content-type': 'application/json' }
})
function start(t) {
  setAnalysisInvestigation(host, { reset: true })
  t.after(() => setAnalysisInvestigation(null, { reset: true }))
}

test('one investigation boundary clears cache, journal and page availability, including same-host restart', t => {
  start(t)
  const revisions = []
  const unsubscribe = subscribeCollected(() => revisions.push(collectedRevision()))
  t.after(unsubscribe)
  beginAnalysisRequest(path).publish(raw({ http_status: 404 }))
  const inFlight = beginAnalysisRequest(path)
  assert.equal(collectedSnapshot(host).calls, 1)
  assert.equal(recentReportRequest(path).http_status, 404)
  assert.equal(siteWarning(host).state, 'missing')
  setAnalysisInvestigation(host)
  assert.equal(collectedSnapshot(host).calls, 1, 'same mounted investigation is not reset')
  setAnalysisInvestigation(host, { reset: true })
  assert.equal(collectedSnapshot(host).calls, 0)
  assert.equal(recentReportRequest(path), null)
  assert.equal(siteWarning(host), null)
  inFlight.publish(raw({ http_status: 503 }))
  inFlight.fail(new Error('late failure'))
  assert.equal(collectedSnapshot(host).calls, 0)
  assert.equal(recentReportRequest(path), null)
  assert.equal(siteWarning(host), null)
  assert.equal(revisions.length, 2)
  assert.ok(revisions[1] > revisions[0])
})

test('a completed HTTP response from the previous investigation cannot display a warning in the new one', async t => {
  start(t)
  let resolve
  t.mock.method(globalThis, 'fetch', () => new Promise(done => { resolve = done }))
  const old = apiRequest(path)
  setAnalysisInvestigation('different.example')
  setAnalysisInvestigation(host)
  resolve(json({ http_status: 404 }))
  assert.equal((await old).http_status, 404, 'the original caller can still settle')
  assert.equal(siteWarning(host), null)
  assert.equal(collectedSnapshot(host).calls, 0)
  assert.equal(recentReportRequest(path), null)
})

test('shared DNS requests and completed DNS results cannot cross investigation boundaries', async t => {
  start(t)
  const pending = []
  const fetch = t.mock.method(globalThis, 'fetch', () => new Promise(resolve => pending.push(resolve)))
  const old = getDiscovery(host)
  const oldWaiter = getDiscovery(host)
  assert.equal(fetch.mock.callCount(), 1)
  setAnalysisInvestigation('different.example')
  setAnalysisInvestigation(host)
  const next = getDiscovery(host)
  assert.equal(fetch.mock.callCount(), 2)
  const current = { public_addresses: ['8.8.8.8'] }
  const previous = { public_addresses: ['1.1.1.1'] }
  // The old finally handler must not remove the in-progress new DNS lookup.
  pending[0](json(previous))
  assert.deepEqual((await old).public_addresses, previous.public_addresses)
  assert.deepEqual((await oldWaiter).public_addresses, previous.public_addresses)
  const nextWaiter = getDiscovery(host)
  assert.equal(fetch.mock.callCount(), 2)
  pending[1](json(current))
  assert.deepEqual((await next).public_addresses, current.public_addresses)
  assert.deepEqual((await nextWaiter).public_addresses, current.public_addresses)
  assert.deepEqual((await getDiscovery(host)).public_addresses, current.public_addresses)
  assert.equal(fetch.mock.callCount(), 2)
  assert.equal(collectedSnapshot(host).calls, 1)
  setAnalysisInvestigation(host, { reset: true })
  const restarted = getDiscovery(host)
  assert.equal(fetch.mock.callCount(), 3)
  pending[2](json(previous))
  assert.deepEqual((await restarted).public_addresses, previous.public_addresses)
})

test('invalidating native reuse preserves historical evidence and failed observation metadata', t => {
  start(t)
  beginAnalysisRequest(path).publish(raw({ http_status: 200 }))
  const recheck = beginAnalysisRequest(path + '?refresh=true')
  assert.equal(recentReportRequest(path), null)
  assert.equal(collectedSnapshot(host).calls, 1)
  recheck.fail({ code: 'TIMEOUT', apiStatus: 'unavailable', message: 'Timed out' })
  assert.equal(collectedSnapshot(host).calls, 2)
  assert.ok(collectedSnapshot(host).results.some(row => row.observation === 2 && row.error?.code === 'TIMEOUT'))
})

test('report reuse and transfer share exact request identity and do not share mutable input objects', t => {
  start(t)
  const query = path + '?scheme=https&path=%2Flogin'
  const equivalent = path + '?path=%2Flogin&refresh=true&scheme=https'
  const ambiguous = path + '?path=%2Flogin&scheme=https&scheme=http'
  const original = raw({ headers: [{ name: 'CSP', value: 'original' }], ioc_reputation: { snapshot_id: 'secret' } })
  const context = { domain: host, scope: host, targetURL: 'https://example.com/login' }
  beginAnalysisRequest(query).publish(original)
  const transfer = createReportTransfer(context, [{ url: query, method: 'GET', raw: original }], {})
  original.headers[0].value = 'changed'
  const cached = recentReportRequest(equivalent)
  assert.equal(cached.headers[0].value, 'original')
  assert.equal(cached.ioc_reputation, undefined)
  cached.headers[0].value = 'reader changed'
  assert.equal(recentReportRequest(query).headers[0].value, 'original')
  assert.equal(transferredResponse(transfer, equivalent).headers[0].value, 'original')
  assert.equal(transferredResponse(transfer, equivalent).ioc_reputation, undefined)
  for (const invalid of [ambiguous, 'http://[', 'https://other.example/api/report', query + '#fragment']) {
    assert.equal(requestKey(invalid), null)
    beginAnalysisRequest(invalid).publish(original)
    assert.equal(recentReportRequest(invalid), null)
    assert.equal(transferredResponse(transfer, invalid), null)
  }
  assert.equal(requestKey(query), requestKey(equivalent))
  assert.notEqual(requestKey(path + '?scheme='), requestKey(path))
  const discovery = '/api/subdomains/example.com'
  assert.equal(requestKey(discovery + '?search=&provider=&hide_dynamic=false&interesting=false'), discovery)
  const resources = '/api/client-side/resources/example.com'
  assert.equal(requestKey(resources + '?lookup_advisories=false&include_third_party=false'), resources)
  assert.notEqual(requestKey(resources + '?lookup_advisories=true'), resources)
  assert.equal(recentReportRequest(query).headers[0].value, 'original')
})

test('transfer hydration distinguishes new observations from revisiting the same request set', () => {
  const first = {}, second = {}
  const initial = changedTransferObservations(null, 'a', [first, null])
  assert.deepEqual(initial.hydration, [first, null])
  assert.equal(changedTransferObservations(initial.seen, 'a', [first, null]), null)
  const updated = changedTransferObservations(initial.seen, 'a', [first, second])
  assert.deepEqual(updated.hydration, [null, second])
  const retargeted = changedTransferObservations(updated.seen, 'b', [first, second])
  assert.deepEqual(retargeted.changed, [null, null])
  assert.deepEqual(retargeted.hydration, [first, second])
})

test('report and transfer publish atomically while a collected export preserves native evidence', () => {
  const generated = { mode: 'selected' }
  const transfer = { report: generated, responses: {} }
  const quick = { ...generated, quick_scan: true }
  const current = reportSnapshot({ transfer: null }, quick, transfer)
  assert.equal(current.report, quick)
  assert.equal(current.transfer.report, quick)
  assert.equal(current.transfer.responses, transfer.responses)
  const collected = { mode: 'collected' }
  const saved = reportSnapshot(current, collected)
  assert.equal(saved.report, collected)
  assert.equal(saved.transfer, current.transfer)
  assert.equal(reportSnapshot(saved, generated, null).transfer, null)
})
