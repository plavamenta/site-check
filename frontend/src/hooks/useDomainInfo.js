import { createContext, useContext, useEffect } from 'react'

export const DomainInfoContext = createContext(null)

export function useDomainInfo() {
  const context = useContext(DomainInfoContext)
  const ensureLoaded = context?.ensureLoaded

  useEffect(() => {
    ensureLoaded?.()
  }, [ensureLoaded])

  if (!context) {
    throw new Error('useDomainInfo requires DomainInfoProvider')
  }

  return context
}
