export function openPanel(id) {
  const panel = document.getElementById(id)
  if (!panel) return
  const toggle = panel.querySelector(':scope > .domain-panel-toggle, :scope > .client-panel-toggle, :scope > .web-panel-toggle, :scope > .rep-panel-toggle')
  if (toggle?.getAttribute('aria-expanded') === 'false') toggle.click()
  requestAnimationFrame(() => {
    toggle?.focus({ preventScroll: true })
    panel.scrollIntoView({ behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' })
  })
}
