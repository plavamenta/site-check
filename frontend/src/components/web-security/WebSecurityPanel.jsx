import { useId, useState } from 'react'

function WebSecurityPanel({
  title,
  accent,
  children,
  defaultExpanded = false,
  expanded,
  onToggle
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

        <span>{title}</span>

        <span>{isExpanded ? '−' : '+'}</span>

      </button>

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

export default WebSecurityPanel