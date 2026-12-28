import { PanelCheckStatus } from '../shared/AnalysisStatus'
import DocLink from '../shared/DocLink'
import { useCheckAll } from '../../hooks/useCheckAll'
import { useId, useState } from 'react'

function DomainPanel({
  title,
  anchor,
  accent,
  children,
  indicator,
  defaultExpanded = false,
  mountInitially = false
}) {
  const [expanded, setExpanded] = useState(defaultExpanded)
  const [hasExpanded, setHasExpanded] = useState(defaultExpanded)

  const panelId = useId()
  const mountPanels = useCheckAll()?.mountPanels

  function handleToggle() {
    setHasExpanded(true)
    setExpanded(previous => !previous)
  }

  return (
    <section
      id={anchor}
      className="panel domain-dropdown"
      style={{ '--domain-accent': accent }}
    >
      <button
        type="button"
        className="domain-panel-toggle"
        aria-expanded={expanded}
        aria-controls={panelId}
        onClick={handleToggle}
      >
        <span className="domain-panel-heading"><span>{title}</span>{indicator}<PanelCheckStatus anchor={anchor}/></span>
        <span>{expanded ? '−' : '+'}</span>
      </button>

      <DocLink anchor={anchor} label={title} />
      <div
        id={panelId}
        className="domain-panel-content"
        hidden={!expanded}
      >
        {(hasExpanded || mountInitially || mountPanels) && children}
      </div>
    </section>
  )
}

export default DomainPanel