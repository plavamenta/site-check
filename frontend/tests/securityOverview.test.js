import assert from 'node:assert/strict'
import test from 'node:test'
import { buildSecurityFindings, securityOverviewState } from '../src/utils/securityFindings.js'
import { buildServerExport } from '../src/utils/resultExport.js'

test('unchecked overview has no severity totals or exportable observations', () => {
  const state = securityOverviewState(null, {})
  assert.equal(state.attempted, false)
  assert.equal(state.available, false)
  assert.deepEqual(state.counts, { critical: null, high: null, warning: null, info: null })
  assert.ok(state.coverage.every(item => item.status === 'Not started'))
})

test('failed checks without evidence do not produce reassuring zeroes', () => {
  const state = securityOverviewState({ status: 'partial', response_insights: null }, {
    tls: { status: 'unavailable', versions: [] },
    documents: { status: 'partial', documents: [{ status: 'unavailable' }] },
    preload: { status: 'unavailable' }
  })
  assert.equal(state.attempted, true)
  assert.equal(state.available, false)
  assert.equal(state.counts.high, null)
})

test('collected supplemental evidence permits export and scoped zero counts', () => {
  for (const supplemental of [
    { preload: { status: 'unknown' } },
    { tls: { status: 'partial', versions: [{ status: 'supported', version: 'TLS 1.3' }] } },
    { documents: { status: 'partial', documents: [{ status: 'missing' }, { status: 'unavailable' }] } },
    { cors: { status: 'partial', probes: [{ status: 'ok' }] } },
  ]) {
    const state = securityOverviewState(null, supplemental)
    assert.equal(state.available, true)
    assert.equal(state.counts.critical, 0)
  }
})

test('a partial redirect chain with a real HTTP observation can be exported', () => {
  const state = securityOverviewState({ status: 'partial', https_redirects: {
    https: { completed: false, chain: [{ status: 301, url: 'https://example.com/' }] }
  } })
  assert.equal(state.available, true)
  assert.equal(state.counts.high, 0)
})

test('specific header findings flow through overview and export without raw header values', () => {
  const result = {
    status: 'ok',
    security_headers: [{
      name: 'Content-Security-Policy', status: 'Review required', value: 'secret-value',
      findings: [
        { code: 'csp_unsafe_eval', severity: 'warning', title: 'CSP permits unsafe-eval',
          detail: 'Effective script source allows evaluation.', recommendation: 'Remove unsafe-eval.' },
        { code: 'csp_object_src', severity: 'info', title: 'CSP object policy',
          detail: 'Object resources allowed.', recommendation: 'Deny object resources.' }
      ]
    }, {
      name: 'Strict-Transport-Security', status: 'Present', value: 'max-age="31536000"', findings: []
    }]
  }
  const state = securityOverviewState(result)
  assert.equal(state.counts.warning, 1)
  assert.equal(state.counts.info, 1)
  assert.equal(state.counts.critical, 0)
  assert.deepEqual(state.findings.map(item => item.title), ['CSP permits unsafe-eval', 'CSP object policy'])
  const exported = buildServerExport('example.com', result, {}, state.findings, state.coverage)
  assert.ok(JSON.stringify(exported).includes('CSP permits unsafe-eval'))
  assert.ok(!JSON.stringify(exported).includes('secret-value'))
})

test('report-only is a specific missing-enforcement finding and partial headers are not treated as final', () => {
  const report = { status: 'ok', security_headers: [{
    name: 'Content-Security-Policy', status: 'Missing',
    findings: [{ code: 'csp_report_only', severity: 'warning',
      title: 'No enforced CSP (report-only observed)', detail: 'No enforcement.' }]
  }] }
  const findings = buildSecurityFindings(report)
  assert.equal(findings.length, 1)
  assert.match(findings[0].title, /report-only/)
  assert.deepEqual(buildSecurityFindings({ ...report, status: 'partial' }), [])
})

test('preflight and optional response policy observations are scoped, exportable and omit raw headers', () => {
  const result = { status: 'ok', response_policies: {
    cache_control: { status: 'observed', values: ['secret-value'] },
    cross_origin: [{ header: 'Cross-Origin-Opener-Policy', policy: 'same-origin', mode: 'enforce', status: 'observed', values: ['secret-value'] }],
    isolation_candidate: false
  } }
  const supplemental = { preflight: { status: 'ok', probes: [
    { kind: 'preflight', http_status: 204, status: 'ok', decision: 'sample_allowed', headers: { key: ['secret-value'] } }
  ] } }
  const state = securityOverviewState(result, supplemental)
  assert.equal(state.findings.length, 0)
  assert.equal(state.coverage.find(row => row.name === 'OPTIONS / preflight').status, 'Completed')
  assert.equal(state.coverage.find(row => row.name === 'Cache & cross-origin policies').status, 'Completed')
  const exported = buildServerExport('example.com', result, supplemental, state.findings, state.coverage)
  assert.equal(exported.json.reports.preflight.probes[0].decision, 'sample_allowed')
  assert.ok(!JSON.stringify(exported).includes('secret-value'))
})

test('403 response header observations do not turn into original-page findings or export fields', () => {
  const report = {
    status: 'partial', http_status: 403, security_headers: null, summary: null,
    cookie_security: null, blocked_response_headers: { http_status: 403,
      fields: [{ name: 'content-security-policy', value: "default-src *" },
        { name: 'set-cookie', value: null, redacted: true }] }
  }
  const state = securityOverviewState(report)
  assert.equal(state.findings.length, 0)
  assert.equal(state.coverage.find(row => row.panel === 'headers').status, 'Unavailable')
  const output = buildServerExport('example.com', report, {}, state.findings, state.coverage)
  assert.ok(!JSON.stringify(output).includes('default-src *'))
})
