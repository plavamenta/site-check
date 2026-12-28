export function WindowDecor() {
  return <div className="editorial-window-decor" aria-hidden="true"><i /><i /><i /></div>
}

export default function WorkspaceWindow({ label, actions, children, className = '' }) {
  return <section className={'editorial-domain workspace-window ' + className}>
    <div className="editorial-domain-bar"><span>{label}</span>
      <div className="workspace-window-tools">{actions}<WindowDecor /></div>
    </div>
    <div className="workspace-window-body">{children}</div>
  </section>
}
