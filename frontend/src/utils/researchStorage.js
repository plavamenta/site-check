// Opt-in, browser-local history. Scope and feature are independent; no URLs,
// credentials, or raw provider payloads are stored.
export function researchKey(feature, scope) {
  return 'sitecheck:research:v1:' + feature + ':' + encodeURIComponent(scope)
}
export function readResearch(feature, scope, fallback, storage) {
  try {
    const record = JSON.parse((storage ?? globalThis.localStorage).getItem(researchKey(feature, scope)))
    return record?.scope === scope && record?.version === 1 && record.data && typeof record.data === 'object'
      ? record.data : fallback
  } catch { return fallback }
}
export function writeResearch(feature, scope, data, storage) {
  try {
    const target = storage ?? globalThis.localStorage
    target.setItem(researchKey(feature, scope), JSON.stringify({ version: 1, scope, data }))
    return true
  } catch { return false }
}
export function clearResearch(feature, scope, storage) {
  try { (storage ?? globalThis.localStorage).removeItem(researchKey(feature, scope)); return true }
  catch { return false }
}
