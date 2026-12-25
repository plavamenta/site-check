import { useCallback, useState } from 'react'
import { AnalysisStatusActions, AnalysisStatusData } from '../hooks/useAnalysisStatus'

export default function AnalysisStatusProvider({ children }) {
  const [checks, setChecks] = useState({})
  const register = useCallback((tab, id, next) => {
    setChecks(previous => {
      const current = previous[tab]?.[id]
      if (!next && !current) return previous
      if (next && current && Object.keys(next).every(key => next[key] === current[key])) return previous
      const entries = { ...previous[tab] }
      if (next) entries[id] = next
      else delete entries[id]
      return { ...previous, [tab]: entries }
    })
  }, [])

  return <AnalysisStatusActions.Provider value={register}>
    <AnalysisStatusData.Provider value={checks}>{children}</AnalysisStatusData.Provider>
  </AnalysisStatusActions.Provider>
}
