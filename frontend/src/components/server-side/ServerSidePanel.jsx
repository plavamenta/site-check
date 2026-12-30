import { PanelCheckStatus } from '../shared/AnalysisStatus'
import DocLink from '../shared/DocLink'
import { useId, useState } from 'react'

function ServerSidePanel({
  title,
  accent,
  children,
  defaultExpanded = false,
  expanded,
  onToggle,
  outcome
}) {

  const [localExpanded, setLocalExpanded] = useState(
    defaultExpanded
  )

  const panelId = useId()

  const isExpanded = expanded ?? localExpanded

  function togglePanel() {

    if (onToggle) {
      onToggle()
    } else {
      setLocalExpanded(previous => !previous)
    }

  }

  return (

    <section
      id={`web-panel-${accent}`}
      className={`panel web-dropdown web-${accent}`}
    >

      <button
        type="button"
        className="web-panel-toggle"
        aria-expanded={isExpanded}
        aria-controls={panelId}
        onClick={togglePanel}
      >

        <span>{title}<PanelCheckStatus anchor={`web-panel-${accent}`}/>{outcome && <span className="panel-outcome">{outcome}</span>}</span>

        <span>{isExpanded ? '−' : '+'}</span>

      </button>

      <DocLink anchor={`web-panel-${accent}`} label={title} />
      <div
        id={panelId}
        className="web-panel-content"
        hidden={!isExpanded}
      >

        {children}

      </div>

    </section>

  )
}

export default ServerSidePanel