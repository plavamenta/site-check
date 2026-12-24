import test from 'node:test'
import assert from 'node:assert/strict'
import {
  normalizeHostname, inScope, getHostnameLabels, buildHostInventory, filterHosts, enrichInfrastructureGroups
} from '../src/utils/hostInventory.js'
import {
  buildInfrastructureRows, groupInfrastructureRows
} from '../src/utils/infrastructureMapping.js'

test('hostname scope uses a DNS label boundary', () => {
  assert.equal(normalizeHostname('  Dev.Example.com. '), 'dev.example.com')
  assert.equal(inScope('example.com', 'example.com'), true)
  assert.equal(inScope('app.example.com.', 'example.com'), true)
  assert.equal(inScope('notexample.com', 'example.com'), false)
  assert.equal(inScope('example.com.invalid', 'example.com'), false)
  assert.equal(inScope('https://dev.example.com/', 'example.com'), false)
  assert.equal(inScope('bad..example.com', 'example.com'), false)
})

test('labels match relative hostname tokens rather than substrings', () => {
  assert.deepEqual(getHostnameLabels('dev-admin.vpn.example.com', 'example.com'),
    ['Development', 'Admin', 'VPN'])
  assert.deepEqual(getHostnameLabels('contest.devops.example.com', 'example.com'), [])
  assert.deepEqual(getHostnameLabels('www.dev.example.com', 'dev.example.com'), [])
  assert.deepEqual(getHostnameLabels('qa-test.example.com', 'example.com'), ['Testing'])
})

test('inventory merges discoveries, manual entries and evidence by hostname', () => {
  const verification = {
    'dev.example.com': { domain: 'dev.example.com', status: 'Resolved', ipv4: ['192.0.2.1'] }
  }
  const report = { domain: 'example.com', hostname: 'dev.example.com', status: 'potential_dangling' }
  const rows = buildHostInventory('example.com', ['DEV.example.com.', 'dev.example.com',
    'example.com.invalid', 'example.com'], ['dev.example.com', 'vpn.example.com'],
    verification, { 'dev.example.com': { report } })
  assert.equal(rows.length, 2)
  assert.equal(rows[0].source, 'Subfinder')
  assert.equal(rows[0].dns, verification['dev.example.com'])
  assert.equal(rows[0].cname, report)
  assert.equal(rows[1].source, 'Manual')
  assert.equal(rows[1].dns, null)
  assert.equal(rows[1].cname, null)
})

test('inventory refuses mismatched hostname and scope evidence', () => {
  const [row] = buildHostInventory('example.com', ['app.example.com'], [], {
    'app.example.com': { domain: 'else.example.com', status: 'Resolved' }
  }, {
    'app.example.com': { report: { domain: 'other.example', hostname: 'app.example.com',
      status: 'potential_dangling' } }
  })
  assert.equal(row.dns, null)
  assert.equal(row.cname, null)
})

test('name, IP, and evidence filters never convert unknowns into findings', () => {
  const rows = buildHostInventory('example.com', ['dev.example.com', 'app.example.com'], [], {
    'dev.example.com': { domain: 'dev.example.com', status: 'Resolved', ipv4: ['192.0.2.1'] }
  }, {
    'dev.example.com': { report: { domain: 'example.com', hostname: 'dev.example.com', status: 'potential_dangling' } },
    'app.example.com': { error: 'timeout' }
  })
  assert.deepEqual(filterHosts(rows, 'Development').map(row => row.hostname), ['dev.example.com'])
  assert.equal(filterHosts(rows, '192.0.2.1').length, 1)
  assert.equal(filterHosts(rows, '', 'interesting').length, 1)
  assert.equal(filterHosts(rows, '', 'dangling').length, 1)
  assert.equal(filterHosts(rows, '', 'resolved').length, 1)
  assert.equal(filterHosts(rows, '', 'unchecked').length, 1)
  assert.equal(rows[1].cnameError, 'timeout')
})

test('shared inventory enriches IP groups without assigning unresolved hosts to an IP', () => {
  const verification = {
    'dev.example.com': {
      domain: 'dev.example.com', status: 'Resolved',
      ipv4: ['192.0.2.1'], ipv6: [], public_addresses: []
    },
    'staging.example.com': {
      domain: 'staging.example.com', status: 'NXDOMAIN', ipv4: [], ipv6: []
    }
  }
  const cnameReports = {
    'dev.example.com': { report: {
      domain: 'example.com', hostname: 'dev.example.com', status: 'target_exists'
    } },
    'staging.example.com': { report: {
      domain: 'example.com', hostname: 'staging.example.com', status: 'potential_dangling'
    } }
  }
  const inventory = buildHostInventory('example.com',
    Object.keys(verification), [], verification, cnameReports)
  const rows = buildInfrastructureRows('example.com', {}, verification, {})
  const groups = enrichInfrastructureGroups(groupInfrastructureRows(rows, 'ip'), inventory)
  assert.equal(groups.length, 1)
  assert.deepEqual(groups[0].hostnames, ['dev.example.com'])
  assert.deepEqual(groups[0].labels, ['Development'])
  assert.deepEqual(groups[0].cnameStatuses, ['CNAME target exists'])
  assert.equal(filterHosts(inventory, '', 'dangling')[0].hostname, 'staging.example.com')
})
