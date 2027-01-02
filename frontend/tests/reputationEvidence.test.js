import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  evidenceDate, newestEvidence, providerEvents, summarizeProvider, defangedIndicator, collectRelatedIndicators
} from '../src/utils/reputationEvidence.js'

const time = '2026-12-01T11:00:00Z'
const latest = '2026-12-03T11:00:00Z'

test('provider timestamps parse UTC and remain unknown for missing events', () => {
  assert.equal(evidenceDate('2026-12-01 11:00:00 UTC'), '2026-12-01T11:00:00.000Z')
  assert.equal(evidenceDate('2026-12-01 11:00:00'), '2026-12-01T11:00:00.000Z')
  assert.equal(evidenceDate(Date.parse(time) / 1000), '2026-12-01T11:00:00.000Z')
  assert.equal(evidenceDate('not a date'), null)
  assert.equal(newestEvidence([null, 'invalid', time, latest]), '2026-12-03T11:00:00.000Z')
  assert.deepEqual(providerEvents('threatfox', { status: 'ok', checked_at: latest, iocs: [
    { first_seen: time, last_seen: null }
  ]}), [
    { label: 'Latest IOC last seen (returned)', at: null },
    { label: 'Latest IOC first seen (returned)', at: '2026-12-01T11:00:00.000Z' }
  ])
  assert.deepEqual(providerEvents('virustotal', { status: 'unavailable', checked_at: latest }), [])
})

test('latest flagged scan is not the latest unflagged or unknown scan', () => {
  const result = providerEvents('urlscan', { status: 'ok', scans: [
    { scanned_at: latest, malicious: null }, { scanned_at: time, malicious: true },
    { scanned_at: '2026-12-02T11:00:00Z', malicious: false }
  ] })
  assert.equal(result[0].at, '2026-12-03T11:00:00.000Z')
  assert.equal(result[1].at, '2026-12-01T11:00:00.000Z')
  assert.equal(providerEvents('urlscan', { status: 'ok', scans: [{ scanned_at: latest, malicious: null }] })[1].at, null)
  assert.equal(providerEvents('virustotal', { status: 'ok', stats: { malicious: 1 }, last_analysis_date: 1700000000 })[0].label, 'Last analysis (flagged)')
})

test('indicators are normalized and defanged without exposing queries, credentials or fragments', () => {
  assert.equal(defangedIndicator('URL', 'https://user:password@Example.COM/a.js?secret=abc#x'), 'hxxps://example[.]com/a[.]js')
  assert.equal(defangedIndicator('URL', 'hxxps://example[.]com/a[.]js?anything'), 'hxxps://example[.]com/a[.]js')
  assert.equal(defangedIndicator('Domain', 'EXAMPLE.COM.'), 'example[.]com')
  assert.equal(defangedIndicator('IP', '8.8.8.8'), '8[.]8[.]8[.]8')
  assert.equal(defangedIndicator('IP:Port', '[2001:4860:4860:0:0:0:0:8888]:443'), '[2001:4860:4860::8888]:443')
  assert.equal(defangedIndicator('URL', 'javascript:alert(1)'), '')
  assert.equal(defangedIndicator('Domain', 'example.com/path'), '')
})

test('related evidence deduplicates while retaining providers and distinct observations', () => {
  const rows = collectRelatedIndicators({
    virusTotal: { url: { status: 'ok', kind: 'url', target: 'https://example.com/a',
      stats: { malicious: 1 }, last_analysis_date: 1700000000 } },
    urlhaus: { status: 'ok', urls: [{ url: 'hxxps://example[.]com/a', date_added: time, status: 'online' }] },
    urlscan: { status: 'ok', scans: [
      { hostname: 'example.com', ip: '8.8.8.8', scanned_at: time, malicious: true },
      { hostname: 'example.com', ip: '8.8.8.8', scanned_at: latest, malicious: false }
    ] },
    abuse: { status: 'ok', ip: '8.8.8.8', total_reports: 0 },
    threatfox: { ip: { status: 'partial', iocs: [
      { ioc_type: 'ip:port', indicator: '8[.]8[.]8[.]8:443', first_seen: time, last_seen: null }
    ] } }
  })
  const url = rows.find(row => row.type === 'URL')
  assert.deepEqual(url.sources, ['URLhaus', 'VirusTotal'])
  assert.equal(url.evidence.length, 2)
  const ip = rows.find(row => row.type === 'IP')
  assert.deepEqual(ip.sources, ['AbuseIPDB', 'urlscan.io'])
  assert.ok(ip.evidence.every(item => item.flagged === false))
  assert.equal(rows.filter(row => row.type === 'IP:Port').length, 1)
  assert.equal(rows.find(row => row.type === 'IP:Port').evidence[0].at, '2026-12-01T11:00:00.000Z')
})

test('failed/no-data reports contribute no indicator evidence', () => {
  assert.deepEqual(collectRelatedIndicators({
    abuse: { status: 'error', ip: '8.8.8.8' },
    urlhaus: { status: 'no_data', urls: [{ url: 'hxxps://example[.]com' }] }
  }), [])
})

test('historical and manual hash observations preserve provider event time and do not imply IP compromise', () => {
  const rows = collectRelatedIndicators({
    virusTotal: { domain: { status: 'ok', kind: 'domain', target: 'example.com', stats: { malicious: 0 }, last_analysis_date: latest } },
    history: [{ base_key: 'reputation:virustotal-domain', provider_status: 'ok', provider_target: 'example.com',
      data: { kind: 'domain', stats: { malicious: 1 }, last_analysis_date: time, categories: { vendor: 'Phishing' } } }],
    manual: [{ provider_status: 'ok', data: { lookup_kind: 'hash', provider: 'VirusTotal', value: 'a'.repeat(64), metrics: { malicious: 2 }, event_at: time } }],
    urlscan: { status: 'ok', scans: [{ hostname: 'example.com', ip: '8.8.8.8', scanned_at: latest, malicious: true }] },
    threatfox: { domain: { status: 'ok', iocs: [{ ioc_type: 'domain', indicator: 'example.com', threat_type: 'botnet_cc', first_seen: time }] } }
  })
  const domain = rows.find(row => row.type === 'Domain')
  assert.deepEqual(domain.categories, ['C2', 'Malware', 'Phishing'])
  assert.deepEqual(domain.directProviders, ['ThreatFox', 'VirusTotal'])
  assert.equal(domain.lastFlagged, '2026-12-03T11:00:00.000Z')
  assert.equal(rows.find(row => row.type === 'IP').lastFlagged, null)
  assert.equal(rows.find(row => row.type === 'Hash').indicator, 'a'.repeat(64))
})

test('redacted URLs may correlate as related evidence but not as exact direct matches', () => {
  const rows = collectRelatedIndicators({
    virusTotal: { url: { status: 'ok', kind: 'url', target: 'https://example.com/a', stats: { malicious: 1 } } },
    urlhaus: { status: 'ok', urls: [{ url: 'https://example.com/a?token=secret', threat: 'malware_download' }] }
  })
  assert.equal(rows.length, 1)
  assert.equal(rows[0].flaggedProviders.length, 2)
  assert.equal(rows[0].directProviders.length, 0)
  assert.equal(rows[0].lastFlagged, null)
  assert.ok(!JSON.stringify(rows).includes('secret'))
})

test('provider configuration status uses the error code rather than message wording', () => {
  const report = { status: 'unavailable', error: 'Credentials unavailable', api: {
    status: 'unavailable', error: { code: 'NOT_CONFIGURED', message: 'Credentials unavailable' }
  } }
  assert.deepEqual(summarizeProvider('virustotal', report), ['—', 'Not configured'])
  assert.deepEqual(summarizeProvider('virustotal', {
    ...report, error: 'API key not configured', api: { status: 'unavailable', error: { code: 'NETWORK_ERROR' } }
  }), ['—', 'Unavailable'])
})
