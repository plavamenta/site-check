import test from 'node:test'
import assert from 'node:assert/strict'
import { collectedClientPage, correlateCSP, comparePolicy } from '../src/utils/cspCorrelation.js'
import { comparisonTargets, corsDifferences } from '../src/utils/corsComparison.js'
import { buildSecurityFindings } from '../src/utils/securityFindings.js'
import { evidenceAge, threatCategories } from '../src/utils/reputationEvidence.js'

const target = 'https://example.com/'
const directive = (sources, state = 'source_list', name = 'script-src-elem') => ({ directive: name, effective_directive: 'script-src', sources, state })
const group = (mode, ...policies) => ({ mode, header_present: true, policies: policies.map(d => ({ directives: [d] })) })
const resource = { directive: 'script-src-elem', url: 'https://cdn.example.com/a.js' }

test('CSP multiple enforced policies intersect and report-only stays separate', () => {
  const policy = group('enforce', directive(['https://cdn.example.com']), directive(["'self'"]))
  assert.equal(comparePolicy(policy, resource, target), 'No source match')
  assert.equal(comparePolicy(group('enforce', directive(["'strict-dynamic'", "'[nonce/hash redacted]'"])), resource, target), 'Indeterminate')
  assert.equal(comparePolicy(group('enforce', directive(['https://cdn.example.com/a.js'])), resource, target), 'Indeterminate')
  const client = { page_url: target, http_status: 200, scripts: [{ kind: 'external', script_type: 'classic', url: resource.url }] }
  const server = { url: target, status: 'ok', http_status: 200, security_headers: [{ name: 'Content-Security-Policy', policies: [policy, group('report_only', directive(['https:']))] }] }
  assert.deepEqual(correlateCSP(server, client).map(r => [r.enforced, r.reportOnly]), [['No source match', 'Source match']])
  assert.equal(correlateCSP(server, { ...client, page_url: 'https://example.com/other' }), null)
  assert.equal(correlateCSP({ ...server, status: 'partial' }, client), null)
})

test('journal correlation selects the latest matching observation without mixing pages', () => {
  const base = { tab: 'client-side', base_key: 'client-side:html', target, observation: 1, provider_status: 'ok',
    data: { page_url: target, scripts: [] } }
  const rows = [base, { ...base, base_key: 'client-side:forms', data: { page_url: target, forms: [{ action: target }] } },
    { ...base, observation: 2, target: target + 'other', data: { page_url: target + 'other' } }]
  assert.equal(collectedClientPage({ results: rows }, target, target).forms.length, 1)
  assert.equal(collectedClientPage({ results: [...rows, { ...base, observation: 3, provider_status: 'error', data: {} }] }, target, target), null)
})

test('CORS comparison limits scope, deduplicates and ignores incomplete checks', () => {
  assert.deepEqual(comparisonTargets('/\n/api\n/api', 'example.com', target), [target, target + 'api'])
  for (const paths of ['/\n//other.com', '/\nhttps://other.com', '/\n/a?x=y', '/\n/a#x', '/\n/a\\b', '/\n/a b', '/\n/a\n/b\n/c\n/d\n/e', '/']) assert.throws(() => comparisonTargets(paths, 'example.com', target))
  const make = (policy, status = 'ok') => ({ report: { status, probes: ['a', 'b'].map(origin => ({ origin, status: 'ok', origin_policy: policy })) } })
  assert.equal(corsDifferences([make('wildcard'), make('reflected', 'partial')]), null)
  assert.equal(corsDifferences([make('wildcard'), make('wildcard')]), false)
  assert.equal(corsDifferences([make('wildcard'), make('reflected')]), true)
})

test('missing CSP has evidence, impact, actionable recommendation and non-XSS limitation', () => {
  const [finding] = buildSecurityFindings({ status: 'ok', security_headers: [{ name: 'Content-Security-Policy', status: 'Missing' }] })
  assert.equal(finding.title, 'Missing Content Security Policy')
  assert.equal(finding.severity, 'warning')
  assert.match(finding.evidence, /not found/)
  assert.match(finding.potentialImpact, /additional layer/i)
  assert.match(finding.recommendation, /actual resources/)
  assert.match(finding.limitation, /does not confirm an XSS/)
})

test('evidence age does not substitute lookup time or future timestamps', () => {
  const now = Date.parse('2026-12-30T00:00:00Z')
  assert.equal(evidenceAge('2026-12-29T00:00:00Z', now).bucket, 'recent')
  assert.equal(evidenceAge('2026-12-15T00:00:00Z', now).bucket, 'older')
  assert.equal(evidenceAge('2026-10-01T00:00:00Z', now).bucket, 'historical')
  assert.equal(evidenceAge(null, now).bucket, 'unknown')
  assert.equal(evidenceAge('2027-01-01T00:00:00Z', now).bucket, 'unknown')
  assert.deepEqual(threatCategories(['phishing', 'malware_download', 'botnet_cc', 'spam']), ['C2', 'Malware', 'Other', 'Phishing'])
})
