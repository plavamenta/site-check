import test from 'node:test'
import assert from 'node:assert/strict'
import { parseAnalysisTarget, getInitialTargetURL, switchTargetScheme, omittedURLNotice } from '../src/utils/analysisTarget.js'

test('retains the original protocol and path', () => {
  assert.deepEqual(parseAnalysisTarget('http://Example.com/products'), {
    hostname: 'example.com', targetURL: 'http://example.com/products'
  })
  assert.equal(parseAnalysisTarget('example.com/login').targetURL, 'https://example.com/login')
  assert.equal(parseAnalysisTarget('example.com').targetURL, 'https://example.com/')
})

test('discards query parameters and fragments before navigation', () => {
  const target = parseAnalysisTarget('https://example.com/login?token=secret#section')
  assert.deepEqual(target, { hostname: 'example.com', targetURL: 'https://example.com/login', omittedQuery: true, omittedFragment: true })
  assert.match(omittedURLNotice(target), /Query parameters and the URL fragment were removed/)
  assert.ok(!JSON.stringify(target).includes('secret'))
  assert.equal(parseAnalysisTarget('example.com/path#anchor?not-a-query').omittedQuery, undefined)
  assert.match(omittedURLNotice(parseAnalysisTarget('example.com/path?')), /Query parameters were removed/)
  assert.equal(omittedURLNotice(parseAnalysisTarget('example.com/path%3Fvalue')), '')
})

test('normalizes a trailing hostname dot', () => {
  assert.equal(parseAnalysisTarget('https://example.com./path').targetURL, 'https://example.com/path')
})

test('rejects unsupported protocols, credentials, ports and paths', () => {
  for (const input of [
    'ftp://example.com/path', 'https://user:password@example.com/path',
    'https://example.com:8443/login', 'https://example.com//login',
    'https://example.com/%GG'
  ]) {
    assert.throws(() => parseAnalysisTarget(input))
  }
})

test('uses the saved target only for the selected hostname', () => {
  assert.equal(getInitialTargetURL('example.com', 'http://example.com/login'), 'http://example.com/login')
  assert.equal(getInitialTargetURL('example.com', 'https://other.com/login'), 'https://example.com/')
  assert.equal(getInitialTargetURL('example.com'), 'https://example.com/')
})

test('rejects IP literals, including URL-canonicalized alternate IPv4 spellings', () => {
  for (const input of ['8.8.8.8', 'http://8.8.8.8/path', '127.1',
    '0x08080808', '134744072', 'http://[2001:db8::1]/']) {
    assert.throws(() => parseAnalysisTarget(input), /domain name, not an IP address/)
  }
})

test('validates hostname labels like the backend while retaining IDN support', () => {
  for (const input of ['localhost', 'a..example.com', '-host.example.com',
    'host_.example.com', 'example.123', 'a'.repeat(64) + '.com']) {
    assert.throws(() => parseAnalysisTarget(input))
  }
  assert.equal(parseAnalysisTarget('https://bücher.example/path').hostname, 'xn--bcher-kva.example')
})

test('protocol switch retains hostname and path without initiating a request', () => {
  const https = 'https://example.com/products'
  const http = switchTargetScheme(https, 'http')
  assert.equal(http, 'http://example.com/products')
  assert.equal(switchTargetScheme(http, 'https'), https)
  assert.equal(switchTargetScheme(https, 'ftp'), https)
  assert.equal(switchTargetScheme('example.com/products', 'http'), 'example.com/products')
})
