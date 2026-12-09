import { useId, useState } from 'react'

function DomainPanel({
  title,
  accent,
  children,
  defaultExpanded = false
}) {

  const [expanded, setExpanded] = useState(defaultExpanded)
  const panelId = useId()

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
        onClick={() => setExpanded(previous => !previous)}
      >

        <span>{title}</span>
        <span>{expanded ? '−' : '+'}</span>

      </button>

      <div
        id={panelId}
        className="domain-panel-content"
        hidden={!expanded}
      >

        {children}

      </div>

    </section>

  )
}

export default DomainPanel
