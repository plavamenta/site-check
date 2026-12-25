import assert from 'node:assert/strict'
import test from 'node:test'
import {
  INVENTORY_SESSION_KEY, readInventorySession, saveInventorySession, clearInventorySession
} from '../src/utils/inventorySession.js'
import { buildCollectedHostInventory } from '../src/utils/hostInventory.js'
import { buildInfrastructureRows } from '../src/utils/infrastructureMapping.js'
import { EMPTY_INVENTORY } from '../src/utils/investigationScope.js'

const target = 'shop.example.com'
const registered = 'example.com'
const name = 'api.shop.example.com'
const ip = '192.0.2.1'
const dns = {
  domain: name, status: 'Resolved', ipv4: [ip], ipv6: [],
  public_addresses: [ip], errors: {}
}
const cname = { report: {
  domain: target, hostname: name, status: 'no_cname', cname_chain: [], resolvers: []
} }
const bgp = { report: { ip, status: 'observed', origin_asns: ['AS64500'], prefix: '192.0.2.0/24' } }
const hosting = { report: { ip, provider: 'Example provider', asn: 'AS64500' } }

function memoryStorage() {
  const values = new Map()
  return {
    getItem: key => values.get(key) ?? null,
    setItem: (key, value) => values.set(key, value),
    removeItem: key => values.delete(key)
  }
}

function narrowInventory() {
  return {
    ...EMPTY_INVENTORY,
    discovery: { domain: target, data: { subdomains: [name], snapshot_id: 'not-persisted' } },
    manualHostnames: ['manual.shop.example.com'],
    verification: { [name]: dns },
    cnameReports: { [name]: cname },
    discoverySources: { [name]: ['crtsh', 'virustotal'] },
    bgpReports: { [ip]: bgp }, hostingReports: { [ip]: hosting },
    secret: 'not-persisted'
  }
}

test('restores collected evidence and network mapping without the passive snapshot', () => {
  const storage = memoryStorage()
  assert.equal(saveInventorySession(target, target, { [target]: narrowInventory() }, storage), true)
  const raw = storage.getItem(INVENTORY_SESSION_KEY)
  assert.equal(raw.includes('not-persisted'), false)
  const restored = readInventorySession(target, storage)
  const data = restored.inventories[target]
  assert.equal(data.discovery, null)
  assert.deepEqual(data.verification, { [name]: dns })
  assert.deepEqual(data.cnameReports, { [name]: cname })
  assert.deepEqual(data.manualHostnames, ['manual.shop.example.com'])
  assert.deepEqual(data.discoverySources, { [name]: ['crtsh', 'virustotal'] })
  assert.deepEqual(data.bgpReports, { [ip]: bgp })
  assert.deepEqual(data.hostingReports, { [ip]: hosting })
  const collected = buildCollectedHostInventory(target,
    data.manualHostnames, data.verification, data.cnameReports, data.discoverySources)
  assert.equal(collected.find(item => item.hostname === name).dns.status, 'Resolved')
  const rows = buildInfrastructureRows(target, null, data.verification, data.bgpReports, data.hostingReports)
  assert.deepEqual(rows[0].hostnames, [name])
  assert.equal(rows[0].provider, 'Example provider')
  assert.equal(rows[0].bgpPrefix, '192.0.2.0/24')
})

test('separates selected registered-domain and target-host inventories', () => {
  const storage = memoryStorage()
  const other = 'mail.example.com'
  saveInventorySession(target, registered, {
    [target]: narrowInventory(),
    [registered]: { ...EMPTY_INVENTORY, manualHostnames: [other] },
    'other.example.net': { ...EMPTY_INVENTORY, manualHostnames: ['www.other.example.net'] }
  }, storage)
  const restored = readInventorySession(target, storage)
  assert.equal(restored.selectedScope, registered)
  assert.deepEqual(restored.inventories[registered].manualHostnames, [other])
  assert.deepEqual(restored.inventories[target].manualHostnames, ['manual.shop.example.com'])
  assert.equal(Object.hasOwn(restored.inventories, 'other.example.net'), false)
})

test('new analysis, including repeated target, starts fresh', () => {
  const storage = memoryStorage()
  saveInventorySession(target, target, { [target]: narrowInventory() }, storage)
  assert.deepEqual(readInventorySession('different.example.com', storage).inventories, {})
  clearInventorySession(storage)
  assert.deepEqual(readInventorySession(target, storage).inventories, {})
  assert.equal(readInventorySession(target, storage).selectedScope, target)
})

test('malformed or out-of-scope evidence cannot leak into restored inventory', () => {
  const storage = memoryStorage()
  storage.setItem(INVENTORY_SESSION_KEY, JSON.stringify({
    version: 1, target, selectedScope: 'attacker.example.net', savedAt: 1000,
    inventories: {
      [target]: {
        verification: { [name]: dns, 'other.example.com': { ...dns, domain: 'other.example.com' },
          'bad.shop.example.com': { ...dns, domain: name } },
        manualHostnames: [name, 'other.example.com', null],
        discoverySources: { [name]: ['crtsh'], 'other.example.com': ['chaos'] },
        bgpReports: { [ip]: { report: { ...bgp.report, ip: '192.0.2.2' } } },
        cnameReports: { [name]: { report: { ...cname.report, domain: registered } } }
      }
    }
  }))
  const data = readInventorySession(target, storage)
  assert.equal(data.selectedScope, target)
  assert.deepEqual(Object.keys(data.inventories[target].verification), [name])
  assert.deepEqual(data.inventories[target].manualHostnames, [name])
  assert.deepEqual(data.inventories[target].discoverySources, { [name]: ['crtsh'] })
  assert.deepEqual(data.inventories[target].bgpReports, {})
  assert.deepEqual(data.inventories[target].cnameReports, {})
})

test('corrupt, blocked and quota-limited storage degrade gracefully', () => {
  const storage = memoryStorage()
  storage.setItem(INVENTORY_SESSION_KEY, 'broken')
  assert.deepEqual(readInventorySession(target, storage).inventories, {})
  saveInventorySession(target, target, { [target]: narrowInventory() }, storage)
  const old = storage.getItem(INVENTORY_SESSION_KEY)
  const blocked = {
    getItem() { throw new Error('Blocked') },
    setItem() { throw new Error('QuotaExceededError') },
    removeItem() { throw new Error('Blocked') }
  }
  assert.deepEqual(readInventorySession(target, blocked).inventories, {})
  assert.equal(saveInventorySession(target, target, {}, blocked), false)
  assert.doesNotThrow(() => clearInventorySession(blocked))
  assert.equal(storage.getItem(INVENTORY_SESSION_KEY), old)
})

test('passive discovery alone is not saved as collected evidence', () => {
  const storage = memoryStorage()
  saveInventorySession(target, registered, {
    [target]: { ...EMPTY_INVENTORY, discovery: narrowInventory().discovery }
  }, storage)
  const data = readInventorySession(target, storage)
  assert.equal(data.selectedScope, registered)
  assert.deepEqual(data.inventories, {})
})
