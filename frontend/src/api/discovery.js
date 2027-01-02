import { ApiError, apiRequest } from './client.js'
import { copyNativeResponse } from '../utils/analysisRequestIdentity.js'
import { discoveryRequestState } from '../utils/analysisResults.js'

// The shared operation survives an individual cancellation, but not the
// departure of its final waiter. Always observe its rejection.
function waitForResult(entry, signal, onIdle) {
  entry.waiters++
  return new Promise((resolve, reject) => {
    let finished = false
    const finish = (deliver, value) => {
      if (finished) return
      finished = true
      signal?.removeEventListener('abort', onAbort)
      entry.waiters--
      if (!entry.waiters && !entry.settled) onIdle()
      deliver(value)
    }
    const onAbort = () => finish(reject, signal.reason)
    signal?.addEventListener('abort', onAbort, { once: true })
    entry.request.then(data => finish(resolve, data), error => finish(reject, error))
    if (signal?.aborted) onAbort()
  })
}

export async function getDiscovery(
  domain,
  { signal, refresh = false } = {}
) {
  signal?.throwIfAborted()

  const { cache, pending } = discoveryRequestState()
  const key = domain.trim().toLowerCase()

  let entry = pending.get(key)

  if (!entry || (refresh && !entry.refresh)) {
    const cached = cache.get(key)
    if (!refresh && cached && cached.expiresAt > Date.now()) {
      return copyNativeResponse(cached.data)
    }
    cache.delete(key)

    // Refresh must bypass an old normal waiter and reach the backend's
    // refresh policy. Concurrent refreshes themselves can share the work.
    entry = { refresh, controller: new AbortController(), waiters: 0, settled: false }
    entry.request = apiRequest(
      `/api/discovery/${encodeURIComponent(key)}`,
      { refresh, signal: entry.controller.signal, errorMessage: 'IP discovery failed' }
    )
      .then(data => {
        if (data.api.status === 'partial' && !data.public_addresses?.length) {
          throw new ApiError('DNS lookup was incomplete; the absence of public IP addresses could not be established.', {
            code: 'DNS_INCOMPLETE', apiStatus: 'partial'
          })
        }
        return data
      })
      .finally(() => {
        entry.settled = true
        if (pending.get(key) === entry) pending.delete(key)
      })

    pending.set(key, entry)
  }

  return copyNativeResponse(await waitForResult(entry, signal, () => {
    if (pending.get(key) === entry) pending.delete(key)
    entry.controller.abort()
  }))
}
