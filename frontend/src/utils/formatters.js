export function formatDateOnly(
  value,
  {
    month = 'long',
    fallback = 'Not available',
    invalidFallback = fallback
  } = {}
) {
  if (!value) return fallback

  const date = new Date(value)

  if (Number.isNaN(date.getTime())) {
    return invalidFallback
  }

  return date.toLocaleDateString('en-GB', {
    day: 'numeric',
    month,
    year: 'numeric',
    timeZone: 'UTC'
  })
}

export function formatDateTime(
  value,
  {
    utc = false,
    compact = false,
    unixSeconds = false,
    fallback = 'Not available',
    invalidFallback = fallback
  } = {}
) {
  if (unixSeconds ? typeof value !== 'number' : !value) {
    return fallback
  }

  const date = new Date(unixSeconds ? value * 1000 : value)

  if (Number.isNaN(date.getTime())) {
    return invalidFallback
  }

  const options = {}

  if (compact) {
    Object.assign(options, {
      day: '2-digit',
      month: 'short',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit'
    })
  }

  if (utc) {
    options.timeZone = 'UTC'
  }

  return date.toLocaleString('en-GB', options) +
    (utc ? ' UTC' : '')
}