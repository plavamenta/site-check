export async function apiRequest(
  url,
  { errorMessage = 'Request failed', ...options } = {}
) {
  const response = await fetch(url, options)

  const contentType = response.headers.get('content-type') || ''

  if (!contentType.includes('application/json')) {
    throw new Error(`Backend returned HTTP ${response.status}`)
  }

  const data = await response.json()

  if (!response.ok) {
    throw new Error(
      typeof data.detail === 'string'
        ? data.detail
        : errorMessage
    )
  }

  return data
}