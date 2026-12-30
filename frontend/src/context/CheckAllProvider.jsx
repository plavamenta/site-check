import { useCallback, useEffect, useRef, useState } from 'react'
import { CheckAllContext } from '../hooks/useCheckAll'
import { CHECK_ALL_PLANS, runCheckPlan, stepFor } from '../utils/checkAll'

export default function CheckAllProvider({ tab, children }) {
  const registry = useRef(new Map())
  const active = useRef(null)
  const [mountPanels, setMountPanels] = useState(false)
  const [progress, setProgress] = useState(null)
  const [outcomes, setOutcomes] = useState(null)
  const [retrying, setRetrying] = useState(false)
  const register = useCallback((id, step) => {
    registry.current.set(id, step)
    return () => {
      if (registry.current.get(id) === step) registry.current.delete(id)
    }
  }, [])

  useEffect(() => () => active.current?.abort(), [])

  const start = () => run(CHECK_ALL_PLANS[tab], false)
  // Retry runs only the named steps, using each panel's refreshing action.
  const retry = plan => run(plan, true)

  async function run(plan, again) {
    if (!plan?.length || active.current) return
    const controller = new AbortController()
    active.current = controller
    // A retry must not load unrelated panels when its own are already mounted.
    if (!again || plan.some(([id]) => !registry.current.has(id))) setMountPanels(true)
    setOutcomes(null)
    setRetrying(again)
    setProgress({ label: 'Preparing checks', completed: 0, total: plan.length })
    try {
      const results = await runCheckPlan(plan, id => stepFor(registry.current.get(id), again), {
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

  return <CheckAllContext.Provider value={{ register, start, retry, retrying, resetSummary, mountPanels, progress, outcomes, running: Boolean(progress), hasPlan: Boolean(CHECK_ALL_PLANS[tab]) }}>
    {children}
  </CheckAllContext.Provider>
}
