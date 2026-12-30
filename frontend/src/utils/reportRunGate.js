// One writer for the report and its associated native observations, even when
// the summary and builder are both mounted in the persistent dashboard.
export function createReportRunGate() {
  let active = null
  return {
    begin(kind) {
      if (active) return null
      active = { kind, controller: new AbortController() }
      return active
    },
    current(run) { return active === run && run !== null },
    finish(run) {
      if (!this.current(run)) return false
      active = null
      return true
    }
  }
}
