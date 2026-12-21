export class ApiError extends Error {
  constructor(message, { code = 'API_ERROR', status = null, cause } = {}) {
    super(message, { cause })
    this.name = 'ApiError'
    this.code = code
    this.status = status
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
      status
    })
  }

  let message = `${errorMessage} (HTTP ${status})`

  if (typeof data?.detail === 'string' && data.detail.trim()) {
    message = data.detail
  } else if (status === 422) {
    message = 'Invalid request parameters (HTTP 422)'
  } else if (status === 429) {
    message = 'Too many requests. Please try again later.'
  }

  return new ApiError(message, {
    code: status === 429 ? 'RATE_LIMITED' : 'HTTP_ERROR',
    status
  })
}

export async function apiRequest(
  url,
  { errorMessage = 'Request failed', ...options } = {}
) {
  let response

  try {
    response = await fetch(url, options)
  } catch (error) {
    if (isCancelled(error, options.signal)) {
      throw error
    }

    throw new ApiError('Unable to connect to the backend. Please try again.', {
      code: 'NETWORK_ERROR',
      cause: error
    })
  }

  let data = null

  if (isJsonResponse(response)) {
    try {
      data = await response.json()
    } catch (error) {
      if (isCancelled(error, options.signal)) {
        throw error
      }

      if (response.ok) {
        throw new ApiError('Backend returned invalid JSON.', {
          code: 'INVALID_RESPONSE',
          status: response.status,
          cause: error
        })
      }
    }
  } else if (response.ok) {
    throw new ApiError('Backend returned an unexpected response format.', {
      code: 'INVALID_RESPONSE',
      status: response.status
    })
  }

  if (!response.ok) {
    throw getHttpError(response, data, errorMessage)
  }

  // Some services return partial results or provider errors with HTTP 200.
  // Let the calling component decide how to display those results.
  return data
}
