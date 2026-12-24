import { useId, useState } from 'react'

function DomainPanel({
  title,
  accent,
  children,
  indicator,
  defaultExpanded = false
}) {
  const [expanded, setExpanded] = useState(defaultExpanded)
  const [hasExpanded, setHasExpanded] = useState(defaultExpanded)

  const panelId = useId()

  function handleToggle() {
    setHasExpanded(true)
    setExpanded(previous => !previous)
  }

  return (
    <section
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
        <span className="domain-panel-heading"><span>{title}</span>{indicator}</span>
        <span>{expanded ? '−' : '+'}</span>
      </button>

      <div
        id={panelId}
        className="domain-panel-content"
        hidden={!expanded}
      >
        {hasExpanded && children}
      </div>
    </section>
  )
}

export default DomainPanel