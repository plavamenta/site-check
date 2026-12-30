import { useRef, useState } from 'react'
import { clearResearch, readResearch, writeResearch } from '../utils/researchStorage'

export function useLocalResearch(feature, scope, fallback, sanitize) {
  // Consumers are keyed by scope; data cannot carry across investigation scopes.
  const [data, setData] = useState(() => sanitize(readResearch(feature, scope, fallback)))
  const latest = useRef(data)
  const [storageError, setStorageError] = useState(false)
  function save(next) {
    const value = sanitize(typeof next === 'function' ? next(latest.current) : next)
    latest.current = value
    setData(value)
    setStorageError(!writeResearch(feature, scope, value))
  }
  function clear() {
    latest.current = sanitize(fallback)
    setData(latest.current)
    setStorageError(!clearResearch(feature, scope))
  }
  return { data, save, clear, storageError }
}
