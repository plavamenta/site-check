import { useState } from 'react'
import { InvestigationContext } from '../hooks/useInvestigation'
import { readCases, saveCase, deleteCase } from '../utils/investigationCase'

export default function InvestigationProvider({ children }) {
  const [saved, setSaved] = useState(() => {
    try { return readCases(window.localStorage) } catch { return [] }
  })
  const [active, setActive] = useState(() => saved[0] || null)
  const [notice, setNotice] = useState('')
  function update(next) {
    setActive(next)
    setNotice('Investigation updated. Save to keep it after refresh.')
  }
  function persist(next = active) {
    if (!next) return
    setActive(next)
    try {
      setSaved(saveCase(window.localStorage, next))
      setNotice('Investigation saved in this browser.')
    } catch (error) { setNotice('Not saved: ' + error.message + ' Export JSON to keep the evidence.') }
  }
  function remove(id) {
    try {
      setSaved(deleteCase(window.localStorage, id))
      if (active?.id === id) setActive(null)
      setNotice('Local saved investigation deleted.')
    } catch (error) { setNotice('Unable to delete: ' + error.message) }
  }
  return <InvestigationContext.Provider value={{ active, saved, notice, update, persist, remove }}>
    {children}
  </InvestigationContext.Provider>
}
