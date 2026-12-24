import test from 'node:test'
import assert from 'node:assert/strict'
import { buildStorageInventory } from '../src/utils/storageInventory.js'

const domain = 'example.com'
const discovered = { domain, data: { subdomains: ['assets.example.com', 'new.example.com'] } }
const reference = {
  provider: 'Azure Blob Storage', account: 'demoassets', bucket: null,
  hostname: 'assets.example.com', endpoint: 'demoassets.blob.core.windows.net',
  access_status: 'not_verified'
}

test('storage evidence uses verified hosts, skips duplicates and counts unchecked', () => {
  const result = buildStorageInventory(domain, discovered, [], {
    'assets.example.com': { domain: 'assets.example.com', status: 'Resolved',
      storage_references: [reference, reference] },
  }, {})
  assert.equal(result.total, 2)
  assert.equal(result.checked, 1)
  assert.equal(result.references.length, 1)
  assert.equal(result.references[0].discovered_hostname, 'assets.example.com')
})

test('old or mismatched DNS evidence is not counted', () => {
  const result = buildStorageInventory(domain, discovered, [], {
    'assets.example.com': { domain: 'different.example.com', storage_references: [reference] },
    'new.example.com': { domain: 'new.example.com', status: 'Resolved' },
  }, {})
  assert.equal(result.checked, 0)
  assert.deepEqual(result.references, [])
})

test('partial verification stays visible and is marked incomplete', () => {
  const result = buildStorageInventory(domain, discovered, [], {
    'assets.example.com': { domain: 'assets.example.com', status: 'Resolved',
      errors: { AAAA: 'Timeout' }, storage_references: [reference] },
  }, {})
  assert.equal(result.incomplete, 1)
  assert.equal(result.references.length, 1)
})
