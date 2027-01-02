// Only the latest issued request for an exact observation can publish current
// state. Retain a bounded number of completed keys for delayed report imports;
// never evict in-flight keys. Evicted observations remain valid history.
const MAX_COMPLETED_KEYS = 1024

export function createRequestOrdering(limit = MAX_COMPLETED_KEYS) {
  const slots = new Map()

  function retire(key, slot) {
    slot.retired = true
    slots.delete(key)
  }

  function trim() {
    let completed = 0
    for (const slot of slots.values()) if (!slot.active) completed++
    if (completed <= limit) return
    for (const [key, slot] of slots) {
      if (!slot.active) {
        retire(key, slot)
        if (--completed <= limit) break
      }
    }
  }

  function begin(key) {
    const slot = slots.get(key) || { latest: 0, authority: 0, active: 0, pending: false, retired: false }
    slots.delete(key)
    slots.set(key, slot)
    const version = ++slot.latest
    slot.active++
    slot.pending = true
    let settled = false
    let accepted = false

    return {
      finish(outcome) {
        if (settled) return false
        settled = true
        slot.active--
        const current = !slot.retired && version === slot.latest
        if (current) {
          slot.pending = false
          // A long-running request that just completed is recent evidence,
          // not the oldest completed key merely because it started first.
          slots.delete(key)
          slots.set(key, slot)
          if (outcome !== 'cancel') {
            slot.authority = version
            accepted = true
          }
        }
        trim()
        return current
      },
      importable() {
        return accepted && !slot.retired && version === slot.authority &&
          (!slot.pending || version === slot.latest)
      }
    }
  }

  function invalidate(matches) {
    for (const [key, slot] of slots) if (matches(key)) retire(key, slot)
  }

  return { begin, invalidate, clear: () => invalidate(() => true) }
}
