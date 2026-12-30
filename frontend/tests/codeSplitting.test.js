import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { build, createServer } from 'vite'
import { createElement as h } from 'react'
import { renderToPipeableStream } from 'react-dom/server'
import { PassThrough } from 'node:stream'
import { MemoryRouter } from 'react-router'

const workspaceRoutes = [
  ['summary', 'InvestigationSummary', 'Investigation Summary'],
  ['documentation', 'Documentation', 'Documentation'],
  ['report', 'ReportBuilder', 'Report Builder']
]
const routes = [
  ['general', 'GeneralInfo', 'Domain Intelligence Security Overview'],
  ['network', 'NetworkIntelligence', 'Network Intelligence Security Overview'],
  ['discovery', 'InfrastructureDiscovery', 'Infrastructure Discovery Security Overview'],
  ['reputation', 'Reputation', 'Intelligence Summary'],
  ['server-side', 'ServerSide', 'Server-Side Security Overview'],
  ['client-side', 'ClientSide', 'Client-Side Security Overview'],
  ['threat-hunting', 'ThreatHunting', 'Script Threat Hunting Security Overview']
]

test('production entry defers analysis and workspace tabs to distinct dynamic chunks', async () => {
  const outDir = await mkdtemp(join(tmpdir(), 'sitecheck-split-'))
  try {
    await build({ logLevel: 'silent', build: { outDir, manifest: true, emptyOutDir: true, reportCompressedSize: false } })
    const manifest = JSON.parse(await readFile(join(outDir, '.vite/manifest.json'), 'utf8'))
    const entry = manifest['index.html']
    assert.ok(entry.isEntry)
    const expected = [...routes, ...workspaceRoutes, ['sample', 'SampleReport']].map(([, name]) => 'src/pages/' + name + '.jsx')
    assert.deepEqual(new Set(entry.dynamicImports), new Set(expected))

    // Follow only static imports: lazy pages must not occur in the initial graph.
    const staticEntries = new Set()
    function visit(key) {
      if (staticEntries.has(key)) return
      staticEntries.add(key)
      for (const dependency of manifest[key].imports || []) visit(dependency)
    }
    visit('index.html')

    const files = new Set()
    for (const page of expected) {
      assert.ok(manifest[page].isDynamicEntry)
      assert.ok(!staticEntries.has(page), page + ' must not be loaded eagerly')
      assert.ok(!files.has(manifest[page].file), page + ' must have its own chunk')
      files.add(manifest[page].file)
      assert.notEqual(manifest[page].file, entry.file)
      assert.ok(!manifest[page].css?.length, 'Page CSS must not change the cascade when the tab opens')
    }
    assert.equal(entry.css.length, 1, 'Global CSS has one deterministic entry')
  } finally {
    await rm(outDir, { recursive: true, force: true })
  }
})

function renderRoute(AppRoutes, path) {
  return new Promise((resolve, reject) => {
    const output = new PassThrough()
    let html = ''
    output.setEncoding('utf8')
    output.on('data', chunk => { html += chunk })
    output.on('end', () => resolve(html))
    output.on('error', reject)

    const stream = renderToPipeableStream(
      h(MemoryRouter, { initialEntries: [path] }, h(AppRoutes)),
      {
        onAllReady() { stream.pipe(output) },
        onShellError: reject,
        onError: reject
      }
    )
  })
}

test('home and direct URLs for every lazy tab render with the existing dashboard context', async () => {
  const server = await createServer({ logLevel: 'silent', server: { middlewareMode: true, hmr: false, watch: null }, appType: 'custom' })
  try {
    const { default: AppRoutes } = await server.ssrLoadModule('/src/AppRoutes.jsx')
    const home = await renderRoute(AppRoutes, '/')
    assert.ok(home.includes('What are we investigating today?'))
    assert.ok(!home.includes('ANALYSIS SECTIONS'))
    assert.ok(home.includes('View a sample report'))

    const sample = await renderRoute(AppRoutes, '/sample')
    assert.match(sample, /Sample data/)
    assert.match(sample, /Recorded on/)
    assert.match(sample, /Key findings/)

    for (const path of ['/nothing-here', '/scan/github.com/nothing-here', '/scan/not_a_domain/summary']) {
      const missing = await renderRoute(AppRoutes, path)
      assert.ok(missing.includes('Page not found'), path)
      assert.ok(!missing.includes('ANALYSIS SECTIONS'), path)
    }

    for (const [slug, , title] of workspaceRoutes) {
      const html = await renderRoute(AppRoutes, '/scan/example.com/' + slug)
      assert.ok(html.includes(title))
      assert.ok(html.includes('ANALYSIS SECTIONS'))
      assert.ok(!html.includes('The section could not be loaded.'))
    }
    for (const [slug, , title] of routes) {
      const html = await renderRoute(AppRoutes, '/scan/example.com/' + slug)
      assert.ok(html.includes(title), 'Missing expected section: ' + slug)
      assert.ok(html.includes('ANALYSIS SECTIONS'), 'Missing dashboard shell: ' + slug)
      assert.ok(html.includes('Last analysis:'), 'Missing overview: ' + slug)
      assert.ok(!html.includes('The section could not be loaded.'), slug)
      if (slug !== 'reputation') {
        assert.ok(html.includes('Check all'), 'Missing Check all button: ' + slug)
        assert.ok(html.includes('--overview-accent') || slug === 'server-side', slug)
      }
      if (slug === 'discovery') {
        assert.match(html, /<button[^>]*aria-expanded="false"[^>]*><span[^>]*><span>Discovered Subdomains<\/span>/)
        // The hidden panel still mounts so automatic discovery and Check all remain available.
        assert.match(html, /id="discovery-subdomains"[\s\S]*?class="domain-panel-content" hidden=""[\s\S]*?Refresh discovery/)
      }
      if (slug === 'reputation') {
        assert.match(html, /<button[^>]*aria-expanded="false"[^>]*aria-controls="related-indicators"[^>]*><span>Related Indicators<\/span>/)
        assert.doesNotMatch(html, /id="related-indicators"/)
      }
      if (['server-side', 'client-side', 'threat-hunting'].includes(slug)) {
        assert.equal((html.match(/class="web-target-panel"/g) || []).length, 1)
        assert.doesNotMatch(html, /class="editorial-domain-body"/)
        assert.match(html, /class="unified-target-heading"/)
        assert.equal((html.match(/Include referenced cross-origin scripts/g) || []).length, slug === 'threat-hunting' ? 1 : 0)
      }
      if (slug === 'threat-hunting') {
        assert.match(html, /Include referenced cross-origin scripts/)
        assert.match(html, /Script Inventory/)
        assert.match(html, /Local Network References/)
        assert.match(html, /JavaScript AST Analysis/)
        assert.match(html, /Obfuscation Analysis/)
        assert.match(html, /YARA Detection/)
        assert.match(html, /Threat Findings/)
        assert.match(html, /IOC Extraction/)
        assert.match(html, /Not available/)
        assert.doesNotMatch(html, /class="overview-check-all" disabled=""/)
      }
    }
  } finally {
    await server.close()
  }
})

test('DNS comparison renders main-analysis source and per-family coverage without rendering API objects as React children', async () => {
  const server = await createServer({ logLevel: 'silent', server: { middlewareMode: true, hmr: false, watch: null }, appType: 'custom' })
  try {
    const { default: DNSComparison } = await server.ssrLoadModule('/src/components/domain/DNSComparison.jsx')
    const addressStatus = { ipv4: 'ok', ipv6: 'no_data' }
    const html = await renderRoute(() => h(DNSComparison, { domain: 'example.com', resolutionSource: 'Multi-resolver', addressStatus }), '/')
    assert.match(html, /Multi-resolver/)
    assert.match(html, /IPv4 — .*Observed/)
    assert.match(html, /IPv6 — .*No addresses observed/)
    // Even an older caller passing the status map as resolutionSource cannot crash.
    const legacy = await renderRoute(() => h(DNSComparison, { domain: 'example.com', resolutionSource: addressStatus }), '/')
    assert.ok(legacy.includes('Compare DNS Resolvers'))
  } finally {
    await server.close()
  }
})
