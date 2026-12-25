import { useCallback, useEffect, useRef, useState } from 'react'
import { CheckAllContext } from '../hooks/useCheckAll'
import { CHECK_ALL_PLANS, runCheckPlan } from '../utils/checkAll'

export default function CheckAllProvider({ tab, children }) {
  const registry = useRef(new Map())
  const active = useRef(null)
  const [mountPanels, setMountPanels] = useState(false)
  const [progress, setProgress] = useState(null)
  const [outcomes, setOutcomes] = useState(null)
  const register = useCallback((id, step) => {
    registry.current.set(id, step)
    return () => {
      if (registry.current.get(id) === step) registry.current.delete(id)
    }
  }, [])

  useEffect(() => () => active.current?.abort(), [])

  async function start() {
    const plan = CHECK_ALL_PLANS[tab]
    if (!plan?.length || active.current) return
    const controller = new AbortController()
    active.current = controller
    setMountPanels(true)
    setOutcomes(null)
    setProgress({ label: 'Preparing checks', completed: 0, total: plan.length })
    try {
      const results = await runCheckPlan(plan, id => registry.current.get(id), {
        signal: controller.signal, onStep: setProgress
      })
      if (!controller.signal.aborted) setOutcomes(results)
    } finally {
      if (active.current === controller) {
        active.current = null
        if (!controller.signal.aborted) setProgress(null)
      }
    }
  }

  function resetSummary() {
    if (!active.current) setOutcomes(null)
  }

  return <CheckAllContext.Provider value={{ register, start, resetSummary, mountPanels, progress, outcomes, running: Boolean(progress) }}>
    {children}
  </CheckAllContext.Provider>
}
