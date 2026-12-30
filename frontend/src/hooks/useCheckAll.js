import { createContext, useContext, useEffect } from 'react'

export const CheckAllContext = createContext(null)

export function useCheckAll() {
  return useContext(CheckAllContext)
}

export function useCheckAllStep(id, run, { retry = null, busy = false, skipReason = null, enabled = true } = {}) {
  const register = useCheckAll()?.register
  useEffect(() => {
    if (!enabled || !register) return
    return register(id, { run, retry, busy, skipReason })
  }, [register, id, run, retry, busy, skipReason, enabled])
}
