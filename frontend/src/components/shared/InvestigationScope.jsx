import { useCheckAll } from '../../hooks/useCheckAll'
import { useId } from 'react'
import { useNetworkInventory } from '../../hooks/useNetworkInventory'

export default function InvestigationScope() {
  const scopeId = useId()
  const batch = useCheckAll()
  const {
    targetHostname, registeredDomain, scope, allowedScopes,
    scopeLoading, scopeError, changeScope, inventoryRestoredAt, inventoryStorageWarning
  } = useNetworkInventory()

  return (
    <section className="panel investigation-scope" aria-label="Investigation scope">
      <div className="info-grid">
        <div className="info-card"><span>Target hostname</span><strong>{targetHostname}</strong></div>
        <div className="info-card"><span>Registered domain</span><strong>{registeredDomain || (scopeLoading ? 'Checking…' : 'Unavailable')}</strong></div>
        <div className="info-card">
          <label htmlFor={scopeId}>Investigation scope</label>
          <select
            id={scopeId}
            value={scope}
            onChange={event => changeScope(event.target.value)}
            disabled={allowedScopes.length < 2 || batch?.running}
          >
            {allowedScopes.map(name => (
              <option key={name} value={name}>{name}</option>
            ))}
          </select>
        </div>
      </div>
      <p className="data-source">
        Discovery and Network cover the selected scope and descendants. Other tabs use the original target; evidence is separate per scope.
      </p>
      {scope !== targetHostname && (
        <p className="data-source">Expanded scope includes sibling hosts of {targetHostname}.</p>
      )}
      {inventoryRestoredAt !== null && inventoryRestoredAt !== undefined && (
        <p className="data-source">Saved session evidence restored ({new Date(inventoryRestoredAt).toLocaleString()}). Previous observations are not automatically rechecked.</p>
      )}
      {inventoryStorageWarning && (
        <p className="error-notice" role="status">Browser session storage is unavailable or full. Some results may not survive a reload; export important findings before leaving.</p>
      )}
      {scopeError && <p className="error-notice">Unable to determine the registered domain. Scope remains limited to the target hostname.</p>}
    </section>
  )
}
