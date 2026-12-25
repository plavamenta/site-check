import { Component, Suspense } from 'react'
import AnalysisState from './AnalysisState'

class SectionBoundary extends Component {
  state = { failed: false }

  static getDerivedStateFromError() {
    return { failed: true }
  }

  render() {
    if (this.state.failed) {
      return (
        <AnalysisState kind="error" detail="Reloading may reset results that have not been saved in this investigation.">
          <span>The section could not be loaded.</span>{' '}
          <button type="button" onClick={() => window.location.reload()}>Reload page</button>
        </AnalysisState>
      )
    }
    return this.props.children
  }
}

export default function LazySection({ children }) {
  return (
    <SectionBoundary>
      <Suspense fallback={<AnalysisState kind="loading">Loading analysis section…</AnalysisState>}>
        {children}
      </Suspense>
    </SectionBoundary>
  )
}
