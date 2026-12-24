import test from 'node:test'
import assert from 'node:assert/strict'
import { readScopeMetadata, getScopeInventory, updateScopeInventory } from '../src/utils/investigationScope.js'
import { buildInfrastructureRows } from '../src/utils/infrastructureMapping.js'

test('accepts target and registrable parent from the backend', () => {
  assert.deepEqual(readScopeMetadata('shop.example.com', {
    target_hostname: 'shop.example.com', registered_domain: 'example.com',
    default_scope: 'shop.example.com', allowed_scopes: ['shop.example.com', 'example.com']
  }), { registeredDomain: 'example.com', allowedScopes: ['shop.example.com', 'example.com'] })
})

test('refuses unrelated or undeclared scope choices', () => {
  const response = {
    target_hostname: 'shop.example.com', registered_domain: 'example.com',
    default_scope: 'shop.example.com', allowed_scopes: ['shop.example.com', 'example.com']
  }
  assert.throws(() => readScopeMetadata('shop.example.com', { ...response, registered_domain: 'other.com' }))
  assert.throws(() => readScopeMetadata('shop.example.com', { ...response, allowed_scopes: [...response.allowed_scopes, 'evil.com'] }))
  assert.throws(() => readScopeMetadata('shop.example.com', { ...response, target_hostname: 'other.com' }))
})

test('keeps inventories and late results isolated by scope', () => {
  let inventories = updateScopeInventory({}, 'shop.example.com', 'discovery', { data: ['api.shop.example.com'] })
  inventories = updateScopeInventory(inventories, 'example.com', 'manualHostnames', previous => [...previous, 'mail.example.com'])
  inventories = updateScopeInventory(inventories, 'shop.example.com', 'manualHostnames', previous => [...previous, 'dev.shop.example.com'])
  assert.deepEqual(getScopeInventory(inventories, 'shop.example.com').manualHostnames, ['dev.shop.example.com'])
  assert.deepEqual(getScopeInventory(inventories, 'example.com').manualHostnames, ['mail.example.com'])
  assert.equal(getScopeInventory(inventories, 'example.com').discovery, null)
  assert.deepEqual(getScopeInventory(inventories, 'shop.example.com').discovery.data, ['api.shop.example.com'])
})

test('mapping retains the original target IP association in expanded scope', () => {
  const rows = buildInfrastructureRows('example.com',
    { ipv4: ['8.8.8.8'], public_addresses: ['8.8.8.8'] },
    { sibling: { status: 'Resolved', domain: 'mail.example.com', ipv4: ['1.1.1.1'], public_addresses: ['1.1.1.1'] } },
    {}, {}, { hostname: 'shop.example.com', data: { ipv4: ['9.9.9.9'], public_addresses: ['9.9.9.9'] } })
  assert.deepEqual(rows.find(row => row.ip === '9.9.9.9').hostnames, ['shop.example.com'])
  assert.deepEqual(rows.find(row => row.ip === '8.8.8.8').hostnames, ['example.com'])
  assert.deepEqual(rows.find(row => row.ip === '1.1.1.1').hostnames, ['mail.example.com'])
})

test('narrow mapping does not include sibling IPs', () => {
  const rows = buildInfrastructureRows('shop.example.com', null,
    { sibling: { status: 'Resolved', domain: 'mail.example.com', ipv4: ['1.1.1.1'], public_addresses: ['1.1.1.1'] } }, {})
  assert.deepEqual(rows, [])
})
