// Compare stable native response references, not the reduced export rows.
// Target switches may require hydrating otherwise unchanged responses.
export function changedTransferObservations(previous, identity, values) {
  const identityChanged = previous?.identity !== identity
  const changed = values.map((value, index) => value !== previous?.values[index] ? value : null)
  if (!identityChanged && values.length === previous?.values.length &&
      values.every((value, index) => value === previous.values[index])) return null
  return {
    seen: { identity, values },
    changed,
    hydration: identityChanged ? values : changed
  }
}
