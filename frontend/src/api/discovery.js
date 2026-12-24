import { ApiError, apiRequest } from './client.js'

const CACHE_TTL = 30_000
const MAX_ENTRIES = 64

const cache = new Map()
const pending = new Map()

function waitForResult(request, signal) {
  if (!signal) return request

  return new Promise((resolve, reject) => {
    const onAbort = () => reject(signal.reason)

    signal.addEventListener('abort', onAbort, { once: true })

    request.then(
      data => {
        signal.removeEventListener('abort', onAbort)
        resolve(data)
      },
      error => {
        signal.removeEventListener('abort', onAbort)
        reject(error)
      }
    )

    if (signal.aborted) onAbort()
  })
}

export async function getDiscovery(
  domain,
  { signal, refresh = false } = {}
) {
  signal?.throwIfAborted()

  const key = domain.trim().toLowerCase()

  let request = pending.get(key)

  if (!request) {
    const cached = cache.get(key)

    if (!refresh && cached && cached.expiresAt > Date.now()) {
      return structuredClone(cached.data)
    }

    cache.delete(key)

    request = apiRequest(
      `/api/discovery/${encodeURIComponent(domain)}`,
      { errorMessage: 'IP discovery failed' }
    )
      .then(data => {
        if (data.api.status === 'partial' && !data.public_addresses?.length) {
          throw new ApiError('DNS lookup was incomplete; the absence of public IP addresses could not be established.', {
            code: 'DNS_INCOMPLETE', apiStatus: 'partial'
          })
        }
        if (data.api.status === 'ok' &&
          !data?.error &&
          Array.isArray(data?.public_addresses) &&
          data.public_addresses.length > 0
        ) {
          cache.set(key, {
            data,
            expiresAt: Date.now() + CACHE_TTL
          })

          if (cache.size > MAX_ENTRIES) {
            cache.delete(cache.keys().next().value)
          }
        }

        return data
      })
      .finally(() => pending.delete(key))

    pending.set(key, request)
  }

  return structuredClone(await waitForResult(request, signal))
}