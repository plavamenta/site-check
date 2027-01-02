import test from 'node:test'
import assert from 'node:assert/strict'
import { createRequestOwner } from '../src/utils/requestLifecycle.js'
import { getDiscovery } from '../src/api/discovery.js'
import { apiRequest } from '../src/api/client.js'

function deferred() {
  let resolve
  const promise = new Promise(yes => { resolve = yes })
  return { promise, resolve }
}

function response(target, data) {
  return new Response(JSON.stringify({
    status: 'ok', target, source: 'Synthetic provider',
    checked_at: '2026-12-30T12:00:00Z', cached: false,
    warnings: [], error: null, data
  }), { headers: { 'content-type': 'application/json' } })
}

test('an owner is inactive until mounted, and blocks duplicate starts synchronously', async () => {
  const owner = createRequestOwner()
  const result = deferred()
  let started = 0
  let finished = 0
  const work = () => { started++; return result.promise }
  const finish = () => { finished++ }
  await owner.run(work, finish)
  assert.equal(started, 0)
  owner.activate()
  const first = owner.run(work, finish)
  await owner.run(work, finish)
  assert.equal(started, 1)
  assert.equal(finished, 0)
  result.resolve()
  await first
  assert.equal(finished, 1)
  await owner.run(work, finish)
  assert.equal(started, 2)
  assert.equal(finished, 2)
})

test('target cancellation detaches old work, including its late finally', async () => {
  const owner = createRequestOwner()
  owner.activate()
  const first = deferred()
  const second = deferred()
  const reports = []
  const finished = []
  let oldSignal
  const old = owner.run(async signal => {
    oldSignal = signal
    const data = await first.promise
    if (!signal.aborted) reports.push(data)
  }, () => finished.push('old'))
  assert.equal(owner.cancel(), true)
  assert.equal(owner.cancel(), false)
  assert.equal(oldSignal.aborted, true)
  const current = owner.run(async signal => {
    const data = await second.promise
    if (!signal.aborted) reports.push(data)
  }, () => finished.push('new'))
  first.resolve('old')
  await old
  assert.deepEqual(finished, [])
  assert.deepEqual(reports, [])
  // Old finally cannot unlock a newer request.
  await owner.run(() => assert.fail('duplicate'), () => assert.fail('duplicate finish'))
  second.resolve('new')
  await current
  assert.deepEqual(reports, ['new'])
  assert.deepEqual(finished, ['new'])
})

test('retiring a provider cancels it and stale callbacks cannot start another lookup', async () => {
  const owner = createRequestOwner()
  owner.activate()
  const result = deferred()
  let signal
  const running = owner.run(s => { signal = s; return result.promise }, () => assert.fail('retired finish'))
  owner.deactivate()
  assert.equal(signal.aborted, true)
  await owner.run(() => assert.fail('retired lookup'), () => assert.fail('retired finish'))
  result.resolve()
  await running
})

test('strict-mode cleanup and reactivation cannot let the old request finish new work', async () => {
  const owner = createRequestOwner()
  const first = deferred()
  const second = deferred()
  owner.activate()
  const old = owner.run(() => first.promise, () => assert.fail('old finish'))
  owner.deactivate()
  owner.activate()
  let finished = false
  const current = owner.run(() => second.promise, () => { finished = true })
  first.resolve()
  await old
  assert.equal(finished, false)
  second.resolve()
  await current
  assert.equal(finished, true)
})

test('a genuine failure releases the owner for a retry', async () => {
  const owner = createRequestOwner()
  owner.activate()
  const error = new Error('Provider unavailable')
  let finished = 0
  await assert.rejects(owner.run(async () => { throw error }, () => { finished++ }), error)
  assert.equal(finished, 1)
  await owner.run(async () => {}, () => { finished++ })
  assert.equal(finished, 2)
})

test('independent provider owners can run concurrently and cancel independently', async () => {
  const a = createRequestOwner()
  const b = createRequestOwner()
  a.activate()
  b.activate()
  const result = deferred()
  let signalA
  let signalB
  let completed = false
  const first = a.run(signal => { signalA = signal; return result.promise }, () => assert.fail('cancelled'))
  const second = b.run(signal => { signalB = signal; return result.promise }, () => { completed = true })
  a.deactivate()
  assert.equal(signalA.aborted, true)
  assert.equal(signalB.aborted, false)
  result.resolve()
  await Promise.all([first, second])
  assert.equal(completed, true)
})

test('cancelling DNS discovery prevents the dependent provider call but preserves shared discovery', async t => {
  const domain = 'request-lifecycle.example.com'
  const result = deferred()
  const fetch = t.mock.method(globalThis, 'fetch', () => result.promise)
  const owner = createRequestOwner()
  owner.activate()
  let cancelled = false
  const task = owner.run(async signal => {
    try {
      const data = await getDiscovery(domain, { signal })
      signal.throwIfAborted()
      await apiRequest('/api/reputation/abuseipdb/' + data.public_addresses[0], { signal })
    } catch (error) {
      assert.equal(error.name, 'AbortError')
      cancelled = true
    }
  }, () => assert.fail('cancelled finish'))
  const other = getDiscovery(domain)
  owner.deactivate()
  await task
  assert.equal(cancelled, true)
  assert.equal(fetch.mock.callCount(), 1)
  assert.equal(fetch.mock.calls[0].arguments[1].signal.aborted, false)
  result.resolve(response(domain, { public_addresses: ['192.0.2.1'] }))
  assert.deepEqual((await other).public_addresses, ['192.0.2.1'])
  assert.equal(fetch.mock.callCount(), 1)
})

test('direct provider cancellation propagates through apiRequest without publishing late state', async t => {
  const target = 'provider-lifecycle.example.com'
  const url = '/api/reputation/urlhaus/' + target
  const reply = deferred()
  const fetch = t.mock.method(globalThis, 'fetch', () => reply.promise)
  const owner = createRequestOwner()
  owner.activate()
  let report
  let failure
  let finished = false

  const task = owner.run(async signal => {
    try {
      const data = await apiRequest(url, { signal, keepReport: true })
      signal.throwIfAborted()
      report = data
    } catch (error) {
      if (!signal.aborted) failure = error
    }
  }, () => { finished = true })

  assert.equal(fetch.mock.callCount(), 1)
  owner.deactivate()
  assert.equal(fetch.mock.calls[0].arguments[1].signal.aborted, true)
  await task
  reply.resolve(response(target, { url_count: 1 }))
  await Promise.resolve()
  assert.equal(report, undefined)
  assert.equal(failure, undefined)
  assert.equal(finished, false)
})

test('cancelled sequential checks retain completed rows and cannot append a late result after restart', async () => {
  const owner = createRequestOwner()
  owner.activate()
  const second = deferred()
  const next = deferred()
  let rows = []
  const first = owner.run(async signal => {
    rows.push('completed')
    const row = await second.promise
    if (!signal.aborted) rows.push(row)
  }, () => assert.fail('old run finished'))
  assert.deepEqual(rows, ['completed'])
  assert.equal(owner.cancel(), true)
  assert.deepEqual(rows, ['completed'])
  rows = []
  const current = owner.run(async signal => {
    const row = await next.promise
    if (!signal.aborted) rows.push(row)
  }, () => {})
  second.resolve('late')
  await first
  assert.deepEqual(rows, [])
  next.resolve('new')
  await current
  assert.deepEqual(rows, ['new'])
})
