import test from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { stripQueryAndFragment, omittedURLNotice } from '../src/utils/analysisTarget.js'
import { cookieOutcome } from '../src/utils/cookieOutcome.js'
import { renderReportHTML } from '../src/utils/reportExport.js'

const sample = JSON.parse(await readFile(new URL('../src/data/sampleReport.json', import.meta.url), 'utf8'))

test('query parameters and fragments are cut before a tab checks the URL', () => {
  const { url, ...omitted } = stripQueryAndFragment('https://example.com/a?token=secret#top')
  assert.equal(url, 'https://example.com/a')
  assert.match(omittedURLNotice(omitted), /^Query parameters and the URL fragment were removed/)
  assert.deepEqual(stripQueryAndFragment('https://example.com/a#x?y'), { url: 'https://example.com/a', omittedQuery: false, omittedFragment: true })
})

test('cookie outcome never presents an unchecked page as clean', () => {
  assert.equal(cookieOutcome(null), '')
  assert.equal(cookieOutcome({ summary: { total: 0, review: 0 } }), 'No cookies in this response')
  assert.equal(cookieOutcome({ summary: { total: 3, review: 2 } }), '2 of 3 need review')
  assert.equal(cookieOutcome({ summary: { total: 1, review: 0 }, unparsed_count: 1 }), '1 cookie, none flagged · 1 unparsed')
})

test('the bundled sample is dated, holds only collected sections and stays labelled when exported', () => {
  assert.ok(Number.isFinite(Date.parse(sample.sample.recorded_at)))
  assert.ok(sample.results.length > 0)
  assert.ok(sample.results.every(row => ['ok', 'partial', 'no_data'].includes(row.status)))
  assert.ok(sample.results.every(row => row.tab !== 'reputation'))
  assert.match(renderReportHTML(sample), /<b>Sample data<\/b> recorded on /)
})
