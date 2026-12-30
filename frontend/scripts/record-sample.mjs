// Records the report shown at /sample. With the backend running:
//   node scripts/record-sample.mjs [domain]
// Reputation providers are never called. Review the diff before committing.
import { writeFileSync } from 'node:fs'
import { unpackReport } from '../src/api/client.js'
import { ALL_REPORT_ITEMS, reportContext, runReport } from '../src/utils/reportPlan.js'

const domain = process.argv[2] || 'github.com'
const api = process.env.SITECHECK_API || 'http://127.0.0.1:8000'
// DNS history comes from VirusTotal, so it is not published by default.
// SKIP=general:dns,server-side:tls leaves out further sections by key.
const skip = new Set(['general:history', ...(process.env.SKIP || '').split(',').filter(Boolean)])
const candidates = ALL_REPORT_ITEMS.filter(item => ['general', 'server-side', 'client-side'].includes(item.tab) && !item.external && !item.optional)

const report = await runReport(candidates.filter(item => !skip.has(item.key)), reportContext(domain, domain, 'https://' + domain + '/'), {
  recent: () => null,
  request: async (url, options = {}) => {
    const response = await fetch(api + url, { method: options.method, headers: options.headers, body: options.body })
    return unpackReport(await response.json(), response.status)
  }
})

// A section that could not be collected is listed by name instead of shown empty.
const results = report.results.filter(row => ['ok', 'partial', 'no_data'].includes(row.status))
if (!results.length) throw new Error('Nothing was collected. Is the backend running at ' + api + '?')
const included = new Set(results.map(row => row.key))
const notIncluded = candidates.filter(item => !included.has(item.key)).map(item => item.label)

writeFileSync(new URL('../src/data/sampleReport.json', import.meta.url),
  JSON.stringify({ sample: { recorded_at: report.generated_at, not_included: notIncluded }, ...report, results }, null, 1) + '\n')
console.log('Saved ' + results.length + ' sections for ' + domain + '. Not included: ' + (notIncluded.join(', ') || 'nothing'))
