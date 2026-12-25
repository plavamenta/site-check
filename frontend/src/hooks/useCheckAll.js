import { createContext, useContext, useEffect } from 'react'

export const CheckAllContext = createContext(null)

export function useCheckAll() {
  return useContext(CheckAllContext)
}

export function useCheckAllStep(id, run, { busy = false, skipReason = null, enabled = true } = {}) {
  const register = useCheckAll()?.register
  useEffect(() => {
    if (!enabled || !register) return
    return register(id, { run, busy, skipReason })
  }, [register, id, run, busy, skipReason, enabled])
}
