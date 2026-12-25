import test from 'node:test'
import assert from 'node:assert/strict'
import { loadDiscoveryInventory, readDiscoveryPage } from '../src/api/subdomains.js'
import { buildCollectedHostInventory, buildHostInventory, isDynamicHostname } from '../src/utils/hostInventory.js'
import { buildStorageInventory } from '../src/utils/storageInventory.js'
import { buildHostExport } from '../src/utils/resultExport.js'
import { getScopeInventory, updateScopeInventory } from '../src/utils/investigationScope.js'

const scope = 'example.com'
const snapshotId = 'a'.repeat(32)

function pageData(names, page = 1, pageSize = 15) {
  const selected = names.slice((page - 1) * pageSize, page * pageSize)
  return {
    domain: scope, snapshot_id: snapshotId, total_found: names.length,
    retained_count: names.length, total_matching: names.length,
    page, page_size: pageSize, total_pages: Math.max(1, Math.ceil(names.length / pageSize)),
    dynamic_count: names.filter(n => isDynamicHostname(n, scope)).length,
    subdomains: selected, details: Object.fromEntries(selected.map(n => [n, ['chaos']])),
    source_counts: { chaos: names.length }, truncated: false,
  }
}

test('paged discovery validates target, snapshot, bounds and page evidence', () => {
  const good = pageData(['app.example.com'])
  assert.equal(readDiscoveryPage(scope, good, snapshotId), good)
  for (const invalid of [
    { ...good, domain: 'other.example.com' },
    { ...good, snapshot_id: 'b'.repeat(32) },
    { ...good, subdomains: ['outside.test'] },
    { ...good, details: {} },
    { ...good, total_matching: 20 },
    { ...good, subdomains: ['app.example.com', 'app.example.com'] }
  ]) {
    assert.throws(() => readDiscoveryPage(scope, invalid, snapshotId), /Unexpected/)
  }
})

test('bulk and export can retrieve full 13600-name snapshot using bounded pages', async () => {
  const names = Array.from({ length: 13_600 }, (_, i) => `host-${i}.example.com`)
  const requested = []
  const inventory = await loadDiscoveryInventory(scope, {
    snapshotId, filters: { provider: 'chaos', hideDynamic: true },
    fetchPage: async (domain, options) => {
      assert.equal(domain, scope)
      assert.equal(options.pageSize, 250)
      assert.equal(options.snapshotId, snapshotId)
      assert.equal(options.provider, 'chaos')
      assert.equal(options.hideDynamic, true)
      requested.push(options.page)
      return pageData(names, options.page, options.pageSize)
    }
  })
  assert.equal(requested.length, 55)
  assert.deepEqual(inventory.names, names)
  assert.deepEqual(inventory.details[names.at(-1)], ['chaos'])
})

test('snapshot transfer aborts on changed ID or duplicate names', async () => {
  const names = Array.from({ length: 251 }, (_, i) => `host-${i}.example.com`)
  for (const change of [
    page => ({ ...page, snapshot_id: 'b'.repeat(32) }),
    page => ({ ...page, subdomains: [names[0]], details: { [names[0]]: ['chaos'] } }),
  ]) {
    await assert.rejects(loadDiscoveryInventory(scope, {
      snapshotId,
      fetchPage: async (_, options) => {
        const data = pageData(names, options.page, options.pageSize)
        return options.page === 2 ? change(data) : data
      }
    }), /snapshot changed|duplicate/)
  }
})

test('cancelling transfer does not request the remaining pages', async () => {
  let calls = 0
  const names = Array.from({ length: 500 }, (_, i) => `host-${i}.example.com`)
  const result = await loadDiscoveryInventory(scope, {
    snapshotId, shouldStop: () => calls > 0,
    fetchPage: async (_, options) => {
      calls++
      return pageData(names, options.page, options.pageSize)
    }
  })
  assert.equal(result, null)
  assert.equal(calls, 1)
})

test('dynamic filtering uses a label, not all numeric or multi-label names', () => {
  assert.equal(isDynamicHostname('host-10.dynamic.example.com', scope), true)
  assert.equal(isDynamicHostname('10.example.com', scope), false)
  assert.equal(isDynamicHostname('dynamic-app.example.com', scope), false)
  assert.equal(isDynamicHostname('dynamic.other.com', scope), false)
})

test('collected evidence and storage references survive when discovery page changes', () => {
  const hostname = 'assets.example.com'
  const verification = {
    [hostname]: {
      domain: hostname, status: 'Resolved', ipv4: ['8.8.8.8'],
      storage_references: [{ hostname, endpoint: 'demo.blob.core.windows.net',
        provider: 'Azure Blob Storage', access_status: 'not_verified' }]
    },
    'unsafe.other.com': { domain: 'unsafe.other.com', status: 'Resolved' }
  }
  const row = buildCollectedHostInventory(scope, ['manual.example.com'], verification, {}, {
    [hostname]: ['crtsh']
  })
  assert.deepEqual(row.map(item => item.hostname), [hostname, 'manual.example.com'])
  assert.deepEqual(row[0].providers, ['crtsh'])
  assert.equal(row[1].source, 'Manual')

  const currentPage = { domain: scope, data: { ...pageData(['different.example.com']), retained_count: 13_600 } }
  const storage = buildStorageInventory(scope, currentPage, [], verification, {})
  assert.equal(storage.discovered, 13_600)
  assert.equal(storage.checked, 1)
  assert.equal(storage.references[0].discovered_hostname, hostname)
})

test('provider evidence is isolated by scope and included in both exports', () => {
  const providerDetails = { 'www.example.com': ['crtsh', 'chaos'] }
  const inventory = updateScopeInventory({}, scope, 'discoverySources', providerDetails)
  assert.deepEqual(getScopeInventory(inventory, 'shop.example.com').discoverySources, {})
  const row = buildHostInventory(scope, ['www.example.com'], [], {}, {}, providerDetails)
  const result = buildHostExport(scope, row)
  assert.deepEqual(result.json.hosts[0].providers, ['crtsh', 'chaos'])
  assert.equal(result.csv[1].at(-1), 'crtsh; chaos')
})
