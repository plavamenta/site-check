export function validateTargetURL(value, domain) {
  let parsed

  try {
    parsed = new URL(value.trim())
  } catch {
    throw new Error('Enter a valid HTTP or HTTPS URL')
  }

  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new Error('Only HTTP and HTTPS URLs are supported')
  }

  if (parsed.hostname.toLowerCase() !== domain.toLowerCase()) {
    throw new Error('The URL must belong to the selected hostname')
  }

  if (
    parsed.username ||
    parsed.password ||
    parsed.search ||
    parsed.hash ||
    parsed.port
  ) {
    throw new Error(
      'Credentials, query parameters, fragments and non-standard ports are not supported in the initial URL'
    )
  }

  return parsed
}
