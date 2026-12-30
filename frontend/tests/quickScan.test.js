import test from 'node:test'
import assert from 'node:assert/strict'
import { ALL_REPORT_ITEMS, QUICK_SCAN, TEMPLATES, runReport } from '../src/utils/reportPlan.js'
import { responses, fixtureFor, unpack } from './helpers/reportAudit.js'

const items = ALL_REPORT_ITEMS.filter(item => QUICK_SCAN.includes(item.key))

test('quick scan never contacts reputation providers and needs no consent', async () => {
  assert.equal(items.length, QUICK_SCAN.length)
  assert.ok(items.every(item => !item.external && !item.optional && item.tab !== 'reputation'))
  assert.deepEqual(TEMPLATES['Quick Security Assessment'], QUICK_SCAN)
  const urls = []
  const request = async url => {
    urls.push(url)
    const item = items.find(i => url === i.url({ domain: 'sitecheck-fixture.com', scope: 'sitecheck-fixture.com', query: 'path=%2F&scheme=https' }))
    return unpack(fixtureFor(item))
  }
  const report = await runReport(items, { domain: 'sitecheck-fixture.com', scope: 'sitecheck-fixture.com', targetURL: 'https://sitecheck-fixture.com/', query: 'path=%2F&scheme=https' },
    { request, recent: () => null })
  assert.equal(urls.length, 4)
  assert.ok(urls.every(url => !/reputation|virustotal|abuseipdb|urlhaus|urlscan|threatfox/i.test(url)), urls.join())
  assert.ok(Object.keys(responses).length > 30)
  assert.deepEqual(report.results.filter(row => !['ok', 'no_data'].includes(row.status)), [])
})
