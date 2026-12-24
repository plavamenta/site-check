import test from 'node:test'
import assert from 'node:assert/strict'
import { parseAnalysisTarget, getInitialTargetURL } from '../src/utils/analysisTarget.js'

test('retains the original protocol and path', () => {
  assert.deepEqual(parseAnalysisTarget('http://Example.com/products'), {
    hostname: 'example.com', targetURL: 'http://example.com/products'
  })
  assert.equal(parseAnalysisTarget('example.com/login').targetURL, 'https://example.com/login')
  assert.equal(parseAnalysisTarget('example.com').targetURL, 'https://example.com/')
})

test('discards query parameters and fragments before navigation', () => {
  assert.equal(parseAnalysisTarget('https://example.com/login?token=secret#section').targetURL,
    'https://example.com/login')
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
