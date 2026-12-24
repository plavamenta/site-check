import test from 'node:test'
import assert from 'node:assert/strict'
import {
  collectDNSUpdates, selectPendingDNSHostnames, runDNSVerification
} from '../src/utils/dnsVerification.js'
import { buildHostInventory } from '../src/utils/hostInventory.js'
import { buildInfrastructureRows } from '../src/utils/infrastructureMapping.js'

const scope = 'example.com'
const names = count => Array.from({ length: count }, (_, i) => `host${i}.${scope}`)
const answer = (domain, status = 'Resolved', errors = {}) => ({
  domain, status, errors,
  ipv4: status === 'Resolved' ? ['192.0.2.1'] : [],
  ipv6: [],
  public_addresses: status === 'Resolved' ? ['192.0.2.1'] : []
})

test('only queues unchecked or incomplete in-scope hostnames', () => {
  const rows = [
    { hostname: 'ok.example.com', dns: answer('ok.example.com') },
    { hostname: 'missing.example.com', dns: answer('missing.example.com', 'NXDOMAIN') },
    { hostname: 'noip.example.com', dns: answer('noip.example.com', 'No A/AAAA') },
    { hostname: 'timeout.example.com', dns: answer('timeout.example.com', 'Timeout') },
    { hostname: 'partial.example.com', dns: answer('partial.example.com', 'Resolved', { AAAA: 'Timeout' }) },
    { hostname: 'legacy.example.com', dns: { ...answer('legacy.example.com'), public_addresses: undefined } },
    { hostname: 'new.example.com' },
    { hostname: 'NEW.EXAMPLE.COM.' },
    { hostname: 'other.test' },
    { hostname: scope }
  ]
  assert.deepEqual(selectPendingDNSHostnames(rows, scope), [
    'timeout.example.com', 'partial.example.com', 'legacy.example.com', 'new.example.com'
  ])
})

test('accepts only requested names with valid and classified DNS responses', () => {
  const updates = collectDNSUpdates(['host0.example.com', 'host1.example.com'], {
    results: [
      answer('HOST0.EXAMPLE.COM.'),
      answer('unrequested.example.com'),
      { ...answer('host1.example.com'), status: 'unexpected' }
    ]
  })
  assert.deepEqual(Object.keys(updates), ['host0.example.com'])
  assert.equal(updates['host0.example.com'].domain, 'host0.example.com')
  assert.throws(() => collectDNSUpdates(['host0.example.com'], {}), /Unexpected/)
})

test('processes all hostnames sequentially in batches of 15 and reports progress', async () => {
  const input = names(32)
  const batches = []
  const progress = []
  let running = false
  const result = await runDNSVerification({
    hostnames: [...input, input[0]],
    verifyBatch: async batch => {
      assert.equal(running, false)
      running = true
      batches.push(batch.length)
      await Promise.resolve()
      running = false
      return batch.length
    },
    onProgress: snapshot => progress.push(snapshot.processed)
  })
  assert.deepEqual(batches, [15, 15, 2])
  assert.deepEqual(progress, [15, 30, 32])
  assert.deepEqual(result, { status: 'completed', processed: 32, total: 32, error: null })
})

test('cancellation keeps the current batch and stops before the next', async () => {
  let stop = false
  let calls = 0
  let saved = {}
  const result = await runDNSVerification({
    hostnames: names(40),
    shouldStop: () => stop,
    verifyBatch: async batch => {
      calls++
      stop = true
      const updates = collectDNSUpdates(batch, { results: batch.map(name => answer(name)) })
      saved = { ...saved, ...updates }
      return Object.keys(updates).length
    }
  })
  assert.equal(calls, 1)
  assert.equal(Object.keys(saved).length, 15)
  assert.equal(result.status, 'cancelled')
  assert.equal(result.processed, 15)
})

test('a failed later request preserves earlier results and supports resume', async () => {
  const input = names(32)
  const snapshots = []
  let saved = {}
  let calls = 0

  const result = await runDNSVerification({
    hostnames: input,
    verifyBatch: async batch => {
      if (++calls === 2) throw new Error('Backend unavailable')
      const updates = collectDNSUpdates(batch, { results: batch.map(name => answer(name)) })
      saved = { ...saved, ...updates }
      return Object.keys(updates).length
    },
    onProgress: () => {
      const mapped = buildInfrastructureRows(scope, {}, saved, {})
      snapshots.push(mapped[0].hostnames.length)
    }
  })

  assert.equal(result.status, 'failed')
  assert.equal(result.error, 'Backend unavailable')
  assert.equal(result.processed, 15)
  assert.deepEqual(snapshots, [15])
  const inventory = buildHostInventory(scope, input, [], saved)
  assert.deepEqual(selectPendingDNSHostnames(inventory, scope), input.slice(15))
})

test('partial response is retained and pauses the queue', async () => {
  let saved = {}
  let calls = 0
  const result = await runDNSVerification({
    hostnames: names(30),
    verifyBatch: async batch => {
      calls++
      const updates = collectDNSUpdates(batch, { results: batch.slice(0, 7).map(name => answer(name)) })
      saved = { ...saved, ...updates }
      return Object.keys(updates).length
    }
  })
  assert.equal(calls, 1)
  assert.equal(result.processed, 7)
  assert.equal(result.status, 'failed')
  assert.equal(Object.keys(saved).length, 7)
})

test('aborting a request never publishes late progress or starts another batch', async () => {
  const controller = new AbortController()
  let calls = 0
  let progress = 0
  const result = await runDNSVerification({
    hostnames: names(30),
    signal: controller.signal,
    verifyBatch: async batch => {
      calls++
      controller.abort()
      return batch.length
    },
    onProgress: () => { progress++ }
  })
  assert.equal(calls, 1)
  assert.equal(progress, 0)
  assert.equal(result.status, 'cancelled')
  assert.equal(result.processed, 0)
})
