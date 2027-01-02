import { useLayoutEffect, useState } from 'react'
import { createRequestOwner } from '../utils/requestLifecycle'

// Scope and consent select an owner. Retiring it during commit prevents
// outdated callbacks from starting work after a domain/consent change.
export function useAnalysisRequest(scope, enabled = true) {
  const [lifecycle, setLifecycle] = useState(() => ({
    scope, enabled, owner: createRequestOwner()
  }))
  if (lifecycle.scope !== scope || lifecycle.enabled !== enabled) {
    setLifecycle({ scope, enabled, owner: createRequestOwner() })
  }
  const { owner } = lifecycle
  const [pending, setPending] = useState(null)

  useLayoutEffect(() => {
    if (enabled) owner.activate()
    return () => owner.deactivate()
  }, [owner, enabled])

  function run(value, work) {
    return owner.run(signal => {
      setPending({ owner, value })
      return work(signal)
    }, () => setPending(null))
  }

  function cancel() {
    if (owner.cancel()) setPending(null)
  }

  return {
    pending: pending?.owner === owner ? pending.value : null,
    run,
    cancel
  }
}
