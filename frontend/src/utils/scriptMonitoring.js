const DIGEST = /^[a-f0-9]{64}$/
const usable = new Set(['ok', 'partial', 'no_data'])
const exactTime = value => typeof value === 'string' && Number.isFinite(Date.parse(value))

function safeURL(value) {
  if (typeof value !== 'string' || value.length > 2048) return null
  try {
    const url = new URL(value)
    if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password || url.search || url.hash) return null
    return url.href
  } catch { return null }
}

export function cleanScriptSnapshots(data) {
  const unique = new Map()
  for (const snapshot of (Array.isArray(data?.snapshots) ? data.snapshots : []).slice(-20)) {
    const target = safeURL(snapshot?.target)
    if (!target || !DIGEST.test(snapshot?.pageId || '') || !exactTime(snapshot.at) ||
      typeof snapshot.thirdParty !== 'boolean' || !Array.isArray(snapshot.scripts)) continue
    const scripts = new Map()
    for (const row of snapshot.scripts.slice(0, 100)) {
      const url = safeURL(row?.url)
      if (!url || !DIGEST.test(row.id || '')) continue
      const sha256 = DIGEST.test(row.sha256 || '') ? row.sha256 : null
      if (scripts.has(row.id)) {
        if (scripts.get(row.id).sha256 !== sha256) scripts.get(row.id).sha256 = null
      } else scripts.set(row.id, { id: row.id, url, sha256 })
    }
    const value = { target, pageId: snapshot.pageId, thirdParty: snapshot.thirdParty, at: snapshot.at,
      complete: snapshot.complete === true, scripts: [...scripts.values()] }
    unique.set(scopeKey(value) + ':' + value.at, value)
  }
  return { snapshots: [...unique.values()].sort((a, b) => Date.parse(a.at) - Date.parse(b.at)).slice(-10) }
}

const scopeKey = snapshot => JSON.stringify([snapshot.target, snapshot.pageId, snapshot.thirdParty])

export function scriptSnapshot(report) {
  if (!usable.has(report?.api?.status || report?.status) || !report?.summary ||
      !Array.isArray(report.scripts)) return null
  const value = { target: report.target_url, pageId: report.page_id, thirdParty: report.include_third_party,
    at: report.checked_at || report.api?.checked_at, complete: report.inventory_complete === true,
    scripts: report.scripts.map(row => ({ id: row.reference_id, url: row.url,
      sha256: row.status === 'collected' ? row.sha256 : null })) }
  return cleanScriptSnapshots({ snapshots: [value] }).snapshots[0] || null
}

export function previousScriptSnapshot(current, observations) {
  if (!current) return null
  return [...observations].filter(item => scopeKey(item) === scopeKey(current) && Date.parse(item.at) < Date.parse(current.at))
    .sort((a, b) => Date.parse(b.at) - Date.parse(a.at))[0] || null
}

export function compareScripts(previous, current) {
  if (!previous || !current || scopeKey(previous) !== scopeKey(current) ||
    Date.parse(previous.at) >= Date.parse(current.at)) return null
  const old = new Map(previous.scripts.map(row => [row.id, row]))
  const next = new Map(current.scripts.map(row => [row.id, row]))
  const rows = []
  for (const [id, row] of next) {
    const before = old.get(id)
    const status = !before ? previous.complete ? 'New' : 'Prior reference unknown' :
      !before.sha256 || !row.sha256 ? 'Unverified' :
        before.sha256 === row.sha256 ? 'Unchanged' : 'Modified'
    rows.push({ ...row, previousHash: before?.sha256 || null, status })
  }
  for (const [id, row] of old) if (!next.has(id)) rows.push({ ...row, sha256: null,
    previousHash: row.sha256, status: current.complete ? 'Removed' : 'Current reference unknown' })
  const rank = { Modified: 0, New: 1, Removed: 2, Unverified: 3, 'Prior reference unknown': 4, 'Current reference unknown': 4, Unchanged: 5 }
  return rows.sort((a, b) => rank[a.status] - rank[b.status] || a.url.localeCompare(b.url))
}
