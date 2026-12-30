import { useCallback, useState } from 'react'
import { AnalysisStatusActions, AnalysisStatusData, AnalysisActivity } from '../hooks/useAnalysisStatus'
import { recordRun } from '../utils/activity'

export default function AnalysisStatusProvider({ children }) {
  const [checks, setChecks] = useState({})
  const [activity, setActivity] = useState([])
  const [lastStatus] = useState(() => new Map())
  const register = useCallback((tab, id, next) => {
    // Effects re-register on unmount/remount, so keep the last reported status
    // separately from the entries that are removed and added again.
    if (next?.status && id !== '_overview') {
      const key = tab + ':' + id
      const before = lastStatus.get(key)
      lastStatus.set(key, next.status)
      setActivity(log => recordRun(log, tab, id, { status: before }, next))
    }
    setChecks(previous => {
      const current = previous[tab]?.[id]
      if (!next && !current) return previous
      if (next && current && Object.keys(next).every(key => next[key] === current[key])) return previous
      const entries = { ...previous[tab] }
      if (next) entries[id] = next
      else delete entries[id]
      return { ...previous, [tab]: entries }
    })
  }, [lastStatus])

  return <AnalysisStatusActions.Provider value={register}>
    <AnalysisStatusData.Provider value={checks}>
      <AnalysisActivity.Provider value={activity}>{children}</AnalysisActivity.Provider>
    </AnalysisStatusData.Provider>
  </AnalysisStatusActions.Provider>
}
