import { pivotHostname, PIVOT_SECTIONS } from '../../utils/investigationCase'

export default function IOCPivotActions({ candidate, onPivot, disabled = false }) {
  if (!pivotHostname(candidate) || !onPivot) return null
  return <div className="ioc-reputation-actions">
    {Object.entries(PIVOT_SECTIONS).map(([section, label]) => <button key={section} type="button" disabled={disabled}
      onClick={() => onPivot(candidate, section)}>Investigate · {label}</button>)}
  </div>
}
