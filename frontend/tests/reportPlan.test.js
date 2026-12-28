import test from 'node:test'
import assert from 'node:assert/strict'
import { ALL_REPORT_ITEMS, TEMPLATES, reportContext, runReport, safeEvidence } from '../src/utils/reportPlan.js'
import { rememberReportRequest, recentReportRequest, clearReportRequests, requestKey } from '../src/utils/reportRequestCache.js'
import { renderReportHTML, reportFindings } from '../src/utils/reportExport.js'
import { summaryChecks, reportSummaryMetrics } from '../src/utils/investigationSummary.js'
import { DOC_PAGES, docMatches, findDocPage } from '../src/utils/documentation.js'
import { CHECKS, STATUS_LABELS } from '../src/utils/analysisStatus.js'

const at = '2026-12-28T15:00:00Z'
const context = reportContext('shop.example.com', 'example.com', 'http://shop.example.com/products?private=ignored')
const select = (...keys) => ALL_REPORT_ITEMS.filter(item => keys.includes(item.key))
const response = (data = {}, status = 'ok', target = 'shop.example.com') => ({ ...data,
  api: { status, target, source: 'Test source', checked_at: at, cached: false, warnings: [], error: ['blocked','unavailable','rate_limited','error'].includes(status) ? { code: status.toUpperCase(), message: 'Test failure' } : null } })
const noRecent = () => null

test('report selections exclude optional ThreatFox, OPTIONS and manual IOC evidence from standard templates', () => {
  const keys = ALL_REPORT_ITEMS.map(i => i.key)
  assert.equal(keys.length, new Set(keys).size)
  for (const template of Object.values(TEMPLATES)) {
    assert.ok(template.every(key => keys.includes(key)))
    assert.ok(template.every(key => !ALL_REPORT_ITEMS.find(i => i.key === key).optional))
  }
  assert.ok(!TEMPLATES['Full Website Assessment'].includes('threat-hunting:ioc-reputation'))
  assert.throws(() => reportContext('shop.example.com', 'example.com', 'https://other.example.com/'), /belong/)
  assert.equal(context.query, 'path=%2Fproducts&scheme=http')
  assert.equal(context.targetURL, 'http://shop.example.com/products')
})

test('same endpoint is requested once; only selected projections returned, and partial failures are preserved', async () => {
  const paths = []
  const report = await runReport(select('general:registration', 'general:tls', 'server-side:headers', 'server-side:redirects', 'server-side:cors'), context, {
    recent: noRecent,
    request: async (url, options) => {
      assert.equal(options.keepReport, true)
      paths.push(url)
      if (url.includes('/cors/')) return response({}, 'rate_limited')
      if (url.includes('/domain/')) return response({ registration: { registrar: 'Test Registrar', email: 'private@example.com' }, endpoints: [{ ip: '203.0.113.5', ssl: { valid: true, certificate_present: true } }] })
      return response({ status: 'ok', security_headers: [{ name: 'HSTS', status: 'Missing', raw: 'secret' }], cookie_security: { cookies: [{ name: 'sid', value: 'cookie-secret', secure: false }] }, https_redirects: { http: { completed: true } } })
    }
  })
  assert.equal(paths.length, 3)
  assert.ok(paths.includes('/api/server-side/headers/shop.example.com?path=%2Fproducts&scheme=http'))
  assert.equal(report.results.length, 5)
  assert.equal(report.results.find(r => r.key === 'server-side:cors').status, 'rate_limited')
  const json = JSON.stringify(report)
  assert.ok(!json.includes('cookie-secret'))
  assert.ok(!json.includes('private@example.com'))
  assert.ok(!json.includes('"raw"'))
  assert.equal(report.results.find(r => r.key === 'general:registration').data.registration.registrar, 'Test Registrar')
})

test('recent exact response reuse preserves original provider cache metadata and timestamps', async () => {
  let calls = 0
  const report = await runReport(select('general:registration'), context, {
    recent: () => response({ registration: { registrar: 'Test' } }),
    request: async () => { calls++; throw Error('unexpected network call') }
  })
  assert.equal(calls, 0)
  assert.equal(report.results[0].reused, true)
  assert.equal(report.results[0].cached, false)
  assert.equal(report.results[0].checked_at, at)
  clearReportRequests()
  const now = Date.parse(at)
  rememberReportRequest('/api/threat-hunting/scripts/shop.example.com?scheme=http&path=%2Fproducts&include_third_party=false&refresh=true', response({ summary: {}, ioc_reputation: { snapshot_id: 'must-not-retain' } }), now)
  const path = '/api/threat-hunting/scripts/shop.example.com?path=%2Fproducts&scheme=http'
  assert.ok(recentReportRequest(path, now + 100))
  assert.equal(recentReportRequest(path, now + 100).ioc_reputation, undefined)
  assert.equal(recentReportRequest(path.replace('scheme=http', 'scheme=https'), now + 100), null)
  assert.equal(recentReportRequest(path + '&include_third_party=true', now + 100), null)
  assert.equal(recentReportRequest(path, now + 61000), null)
  assert.equal(requestKey('/api/dns-records/example.com?resolver=cloudflare'), '/api/dns-records/example.com')
  clearReportRequests()
})

test('privacy-sensitive checks require consent; saved IOC reputation never triggers network', async () => {
  await assert.rejects(runReport(select('reputation:threatfox'), context, { request: async () => assert.fail('no consent'), recent: noRecent }), /confirm/i)
  const report = await runReport(select('threat-hunting:ioc-reputation'), { ...context, manualEvidence: [{ provider: 'VirusTotal', report: { api: { checked_at: at, status: 'ok' }, metrics: { malicious: 1 } } }] }, { request: async () => assert.fail('manual evidence must not trigger network'), recent: noRecent })
  assert.equal(report.results[0].status, 'partial')
  assert.equal(report.results[0].data[0].report.api.checked_at, at)
  const empty = await runReport(select('threat-hunting:ioc-reputation'), context, { request: async () => assert.fail('manual evidence must not trigger network'), recent: noRecent })
  assert.equal(empty.results[0].status, 'unavailable')
})

test('bounded discovery verification and mapping share a single verification; CNAME jobs respect concurrency and scope', async () => {
  let active = 0, peak = 0, verifications = 0
  const cname = []
  const names = Array.from({ length: 18 }, (_, i) => 'host' + i + '.example.com')
  const report = await runReport(select('discovery:verification', 'discovery:cname', 'network:mapping'), context, {
    recent: noRecent,
    request: async (url, options) => {
      active++; peak = Math.max(peak, active)
      await new Promise(resolve => setTimeout(resolve, 2))
      active--
      if (url.includes('/verify')) {
        verifications++
        const { hostnames } = JSON.parse(options.body)
        assert.equal(hostnames.length, 15)
        assert.ok(hostnames.every(name => name.endsWith('.example.com')))
        return response({ total_checked: 15, results: [{ domain: names[0], status: 'Resolved', public_addresses: ['203.0.113.5'] }] })
      }
      if (url.includes('/dangling-dns/')) {
        cname.push(new URL('https://localhost' + url).searchParams.get('hostname'))
        return response({ cname_chain: [], status: 'no_cname' }, 'no_data')
      }
      if (url.includes('/subdomains/')) return response({ subdomains: ['unrelated.test', ...names], total_found: 19 })
      return response({ public_addresses: ['203.0.113.5'] })
    }
  })
  assert.equal(verifications, 1)
  assert.equal(cname.length, 15)
  assert.ok(peak <= 3)
  assert.equal(report.results.find(r => r.key === 'network:mapping').data.verified[0].domain, names[0])
})

test('abort stops queued requests and returns partial cancelled report', async () => {
  const controller = new AbortController()
  let started = 0
  const promise = runReport(select('general:ct', 'general:dns', 'general:history', 'general:dns-security', 'server-side:headers'), context, {
    signal: controller.signal, concurrency: 1, recent: noRecent,
    request: async (url, { signal }) => {
      started++
      return new Promise((resolve, reject) => signal.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')), { once: true }))
    }
  })
  await new Promise(resolve => setTimeout(resolve, 5))
  controller.abort()
  const report = await promise
  assert.equal(started, 1)
  assert.equal(report.cancelled, true)
  assert.ok(report.results.every(row => row.status === 'cancelled'))
})

test('report export escapes untrusted strings, strips raw material, and retains status/source', async () => {
  const data = safeEvidence({ raw: 'secret', cookie_value: 'secret-cookie', url: 'https://user:pw@example.com/path?token=secret#fragment', title: '<script>alert(1)</script>' })
  assert.equal(data.raw, undefined)
  assert.equal(data.cookie_value, undefined)
  assert.equal(data.url, 'https://example.com/path')
  const report = await runReport(select('general:registration'), context, { recent: noRecent, request: async () => response({ registration: { registrar: '<script>alert(1)</script>' } }) })
  const html = renderReportHTML(report)
  assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'))
  assert.ok(!html.includes('<script>'))
  assert.ok(html.includes('Test source'))
  assert.ok(html.includes('Content-Security-Policy'))
  assert.deepEqual(reportFindings(report), [])
})

test('summary includes report-only evidence, does not replace live checks or mix expanded scopes', () => {
  const report = { target: context.domain, investigation_scope: context.scope, results: [
    { tab: 'general', key: 'general:registration', status: 'ok', source: 'Report', checked_at: at, data: {}, label: 'Registration' },
    { tab: 'discovery', key: 'discovery:subfinder', status: 'ok', source: 'Report', checked_at: at, data: { total_found: 12 }, label: 'Subfinder' },
  ] }
  const local = { general: { registration: { status: 'checking' } } }
  const merged = summaryChecks(local, report, context.domain, context.scope)
  assert.equal(merged.general.registration.status, 'checking')
  assert.equal(merged.discovery.subfinder.reportKey, 'discovery:subfinder')
  assert.equal(summaryChecks(local, report, context.domain, context.domain).discovery, undefined)
  assert.equal(reportSummaryMetrics(report, context.domain, context.scope).subdomains, 12)
  assert.equal(reportSummaryMetrics(report, context.domain, context.domain).subdomains, null)
})

test('manual covers all linked analysis panels and preserves distinct status labels', () => {
  const ids = DOC_PAGES.flatMap(page => page.entries.map(e => e.id))
  assert.equal(ids.length, new Set(ids).size)
  for (const [, , panel] of Object.values(CHECKS).flat()) if (panel) assert.ok(ids.includes(panel), panel)
  assert.equal(findDocPage('yara-detection').id, 'threat-hunting-extra')
  assert.ok(docMatches('Tree-sitter').some(match => match.entry.id === 'javascript-ast-analysis'))
  assert.equal(STATUS_LABELS.observed, 'Completed')
  assert.equal(STATUS_LABELS.not_checked, 'Not started')
  assert.notEqual(STATUS_LABELS.blocked, STATUS_LABELS.unavailable)
})

test('large subdomain report uses a stable snapshot, retains all hostnames and sources, and does not verify automatically', async () => {
  const snapshot = 'a'.repeat(32)
  const names = Array.from({ length: 1000 }, (_, i) => 'host' + i + '.example.com')
  const urls = []
  const report = await runReport(select('discovery:subfinder'), { ...context, subdomainLimit: 1000 }, {
    recent: noRecent,
    request: async url => {
      const params = new URL('http://localhost' + url).searchParams
      const page = Number(params.get('page'))
      assert.equal(params.get('page_size'), '250')
      assert.equal(params.get('hide_dynamic'), 'true')
      if (page > 1) assert.equal(params.get('snapshot_id'), snapshot)
      const hosts = names.slice((page-1)*250, page*250)
      urls.push(url)
      return response({ domain: context.scope, snapshot_id: snapshot, page, page_size: 250, total_pages: 4,
        total_matching: 1000, total_found: 1200, retained_count: 1200, subdomains: hosts,
        details: Object.fromEntries(hosts.map(host => [host, ['crtsh', 'virustotal']])) })
    }
  })
  assert.equal(urls.length, 4)
  const row = report.results[0]
  assert.equal(row.status, 'ok')
  assert.equal(row.data.subdomains.length, 1000)
  assert.equal(Object.keys(row.data.details).length, 1000)
  assert.equal(row.data.included_count, 1000)
  assert.deepEqual(row.data.details[names.at(-1)], ['crtsh', 'virustotal'])
  const html = renderReportHTML(report)
  assert.ok(html.includes(names.at(-1)))
  assert.ok(html.includes('Discovery providers'))
  assert.ok(html.includes('@page'))
  assert.ok(!html.includes('<pre>'))
  assert.ok(!JSON.stringify(report).includes(snapshot))
})

test('snapshot expiry preserves completed pages, reports partial, and never mixes snapshots', async () => {
  const snapshot = 'b'.repeat(32)
  const names = Array.from({ length: 250 }, (_, i) => 'host' + i + '.example.com')
  let calls = 0
  const report = await runReport(select('discovery:subfinder'), { ...context, subdomainLimit: 500 }, {
    recent: noRecent,
    request: async () => {
      if (++calls === 2) throw Error('HTTP 409')
      return response({ domain: context.scope, snapshot_id: snapshot, page: 1, page_size: 250,
        total_matching: 500, total_pages: 2, subdomains: names, details: {} })
    }
  })
  assert.equal(report.results[0].status, 'partial')
  assert.equal(report.results[0].data.included_count, 250)
  assert.match(report.results[0].warnings.join(' '), /409/)
})

test('DNS check limit is independent and backend requests never exceed fifteen hostnames', async () => {
  const names = Array.from({ length: 50 }, (_, i) => 'host' + i + '.example.com')
  const batches = []
  const report = await runReport(select('discovery:subfinder', 'discovery:verification'), { ...context, subdomainLimit: 15, dnsCheckLimit: 50 }, {
    recent: noRecent,
    request: async (url, options) => {
      if (url.endsWith('/verify')) {
        const { hostnames } = JSON.parse(options.body)
        batches.push(hostnames)
        return response({ total_checked: hostnames.length, results: hostnames.map(domain => ({domain, status: 'Resolved'})) })
      }
      return response({ subdomains: names, total_matching: 50, total_found: 50, details: {} })
    }
  })
  assert.equal(report.results[0].data.included_count, 15)
  assert.deepEqual(batches.map(batch => batch.length), [15, 15, 15, 5])
  assert.equal(report.results[1].data.total_checked, 50)
  assert.equal(report.results[1].data.results.length, 50)
})

test('report export explicitly distinguishes no data, failure, missing fields, false and zero', async () => {
  const report = await runReport(select('client-side:forms', 'general:dns', 'reputation:urlhaus'), { ...context, consent: true }, {
    recent: noRecent,
    request: async url => url.includes('/client-side/') ? response({ forms: [], summary: { forms: 0, http_forms: 0, flag: false } }) :
      url.includes('/dns-records/') ? response({ records: [] }, 'no_data') : response({}, 'blocked')
  })
  assert.equal(report.results[0].status, 'no_data')
  const html = renderReportHTML(report)
  assert.match(html, /No data — no matching records/)
  assert.match(html, /No evidence available for this check/)
  assert.match(html, /Test failure/)
  assert.match(html, />false</)
  assert.match(html, />0</)
  assert.ok(!html.includes('<pre>'))
})
