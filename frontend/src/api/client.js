import { noteAvailability } from '../utils/siteAvailability.js'
import { collectedEpoch, rememberCollectedResponse, rememberCollectedFailure } from '../utils/collectedEvidence.js'
import { rememberReportRequest, reportCacheGeneration, forgetReportRequest } from '../utils/reportRequestCache.js'
export class ApiError extends Error {
  constructor(message, { code = 'API_ERROR', status = null, apiStatus = null, cause } = {}) {
    super(message, { cause })
    this.name = 'ApiError'
    this.code = code
    this.status = status
    this.apiStatus = apiStatus
  }
}

function isCancelled(error, signal) {
  return error?.name === 'AbortError' || signal?.aborted === true
}

function isJsonResponse(response) {
  const mediaType = (response.headers.get('content-type') || '')
    .split(';')[0]
    .trim()
    .toLowerCase()

  return mediaType === 'application/json' || mediaType.endsWith('+json')
}

function getHttpError(response, data, errorMessage) {
  const { status } = response

  // Do not expose internal server error details to the UI.
  if (status >= 500) {
    return new ApiError(`${errorMessage} (HTTP ${status}). Try again later.`, {
      code: 'SERVER_ERROR',
      status,
      apiStatus: status === 503 ? 'unavailable' : 'error'
    })
  }

  let message = `${errorMessage} (HTTP ${status})`

  if (typeof data?.error?.message === 'string' && data.error.message.trim()) {
    message = data.error.message
  } else if (status === 422) {
    message = 'Invalid request parameters (HTTP 422)'
  } else if (status === 429) {
    message = 'Too many requests. Please try again later.'
  }

  return new ApiError(message, {
    code: data?.error?.code || (status === 429 ? 'RATE_LIMITED' : 'HTTP_ERROR'),
    status,
    apiStatus: FAILED.has(data?.status) ? data.status : status === 429 ? 'rate_limited' : status === 403 ? 'blocked' : 'error'
  })
}

const STATUSES = new Set(['ok', 'partial', 'no_data', 'unavailable', 'blocked', 'rate_limited', 'error'])
const FAILED = new Set(['unavailable', 'blocked', 'rate_limited', 'error'])

export function unpackReport(envelope, { keepReport = false } = {}) {
  const { status, target, source, checked_at, cached, warnings, error, data } = envelope || {}
  const validError = FAILED.has(status)
    ? typeof error?.code === 'string' && typeof error?.message === 'string' && !!error.message
    : error === null

  if (!STATUSES.has(status) || !(target === null || typeof target === 'string') ||
      typeof source !== 'string' || !source ||
      typeof checked_at !== 'string' || !Number.isFinite(Date.parse(checked_at)) ||
      !(cached === null || typeof cached === 'boolean') ||
      !Array.isArray(warnings) || warnings.some(item => typeof item !== 'string') ||
      !data || typeof data !== 'object' || Array.isArray(data) || !validError) {
    throw new ApiError('Backend returned an unexpected API response.', { code: 'INVALID_RESPONSE' })
  }

  if (FAILED.has(status) && !keepReport) {
    throw new ApiError(error.message, { code: error.code, apiStatus: status })
  }

  // The wire envelope is the contract. Existing report renderers retain their
  // domain-specific fields (including finding status) without confusing them
  // with the API outcome. Metadata is available to every panel.
  return {
    ...data,
    api: { status, target, source, checked_at, cached, warnings, error }
  }
}

// Include the existing 60 s backend queue, the longest normal analyses, and
// response transfer. Subfinder deliberately has a separate, longer budget.
export const DEFAULT_REQUEST_TIMEOUT_MS = 150_000
export const SUBFINDER_REQUEST_TIMEOUT_MS = 280_000

export function requestTimeoutMs(url, method = 'GET') {
  return method.toUpperCase() === 'GET' && /^\/api\/subdomains\/[^/?]+(?:\?|$)/.test(url)
    ? SUBFINDER_REQUEST_TIMEOUT_MS
    : DEFAULT_REQUEST_TIMEOUT_MS
}

export async function apiRequest(
  url,
  { errorMessage = 'Request failed', keepReport = false, timeoutMs,
    signal: callerSignal, ...options } = {}
) {
  const generation = reportCacheGeneration()
  const evidenceEpoch = collectedEpoch()
  const cacheable = !options.method || options.method.toUpperCase() === 'GET'
  const duration = timeoutMs ?? requestTimeoutMs(url, options.method)
  const controller = new AbortController()
  let timedOut = false
  const onCallerAbort = () => controller.abort(callerSignal.reason)
  if (callerSignal?.aborted) onCallerAbort()
  else callerSignal?.addEventListener('abort', onCallerAbort, { once: true })

  let onAbort
  const cancelled = new Promise((_, reject) => {
    onAbort = () => reject(controller.signal.reason ?? new DOMException('Aborted', 'AbortError'))
    if (controller.signal.aborted) onAbort()
    else controller.signal.addEventListener('abort', onAbort, { once: true })
  })
  const timer = setTimeout(() => {
    timedOut = true
    controller.abort(new DOMException('Request timed out', 'TimeoutError'))
  }, duration)

  try {
    return await Promise.race([
      cancelled,
      performRequest(url, { errorMessage, keepReport, ...options, signal: controller.signal },
        generation, evidenceEpoch, cacheable)
    ])
  } catch (error) {
    if (!timedOut || callerSignal?.aborted) throw error
    if (cacheable && generation === reportCacheGeneration()) forgetReportRequest(url)
    const failure = new ApiError('The backend did not respond in time. Please try again.', {
      code: 'TIMEOUT', apiStatus: 'unavailable', cause: error
    })
    rememberCollectedFailure(url, failure, evidenceEpoch)
    throw failure
  } finally {
    clearTimeout(timer)
    controller.signal.removeEventListener('abort', onAbort)
    callerSignal?.removeEventListener('abort', onCallerAbort)
  }
}

async function performRequest(
  url, { errorMessage, keepReport, ...options }, generation, evidenceEpoch, cacheable
) {
  options.signal.throwIfAborted()
  if (cacheable && /[?&]refresh=true(?:&|$)/.test(url)) forgetReportRequest(url)
  let response

  try {
    response = await fetch(url, options)
    options.signal.throwIfAborted()
  } catch (error) {
    if (isCancelled(error, options.signal)) {
      throw error
    }

    if (cacheable && generation === reportCacheGeneration()) forgetReportRequest(url)
    const failure = new ApiError('Unable to connect to the backend. Please try again.', {
      code: 'NETWORK_ERROR', cause: error
    })
    rememberCollectedFailure(url, failure, evidenceEpoch)
    throw failure
  }

  let data = null

  if (isJsonResponse(response)) {
    try {
      data = await response.json()
      options.signal.throwIfAborted()
    } catch (error) {
      if (isCancelled(error, options.signal)) {
        throw error
      }

      if (response.ok) {
        const failure = new ApiError('Backend returned invalid JSON.', {
          code: 'INVALID_RESPONSE', status: response.status, cause: error
        })
        rememberCollectedFailure(url, failure, evidenceEpoch)
        throw failure
      }
    }
  } else if (response.ok) {
    const failure = new ApiError('Backend returned an unexpected response format.', {
      code: 'INVALID_RESPONSE', status: response.status
    })
    if (!options.signal?.aborted) rememberCollectedFailure(url, failure, evidenceEpoch)
    throw failure
  }

  options.signal.throwIfAborted()
  if (!response.ok) {
    if (cacheable && generation === reportCacheGeneration()) forgetReportRequest(url)
    const failure = getHttpError(response, data, errorMessage)
    if (!options.signal?.aborted) rememberCollectedFailure(url, failure, evidenceEpoch)
    throw failure
  }

  let report
  try { report = unpackReport(data, { keepReport: true }) } catch (error) {
    if (cacheable && generation === reportCacheGeneration()) forgetReportRequest(url)
    if (!options.signal?.aborted) rememberCollectedFailure(url, error, evidenceEpoch)
    throw error
  }
  if (!options.signal?.aborted) {
    rememberCollectedResponse(url, report, evidenceEpoch)
    noteAvailability(url, report)
  }
  if (FAILED.has(report.api.status) && !keepReport) {
    if (cacheable && generation === reportCacheGeneration()) forgetReportRequest(url)
    throw new ApiError(report.api.error.message, { code: report.api.error.code, apiStatus: report.api.status })
  }
  if (cacheable && !options.signal?.aborted && generation === reportCacheGeneration()) rememberReportRequest(url, report)
  return report
}
