
export default function AnalysisState({ kind = 'empty', children, detail, progress = false }) {
  return <div className={'analysis-state analysis-state-' + kind} role={kind === 'error' ? 'alert' : 'status'}>
    {kind === 'loading' && <span className="analysis-spinner" aria-hidden="true" />}
    <div className="analysis-state-content">
      <span>{children}</span>
      {detail && <small>{detail}</small>}
      {kind === 'loading' && progress && <div className="analysis-progress-track" aria-hidden="true"><span /></div>}
    </div>
  </div>
}
